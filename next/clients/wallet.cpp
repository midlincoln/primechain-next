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
#include "primechain_next/codec.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"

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
                 "  keygen --key FILE [--plain]           a new hybrid key (ML-DSA-65 + Ed448) from 24 backup words,\n"
                 "                                        shown once; the file is locked with a passphrase\n"
                 "                                        (--plain: unlocked, for tests only)\n"
                 "  restore --key FILE [--words-file F]   rebuild the key file from the 24 words (read from the\n"
                 "                                        terminal, standard input or F), with a new passphrase\n"
                 "  lock --key FILE                       add a passphrase to a plain key file\n"
                 "  address --key FILE                    the address of a key (no passphrase needed)\n"
                 "  balance --network ID --connect HOST:PORT (--key FILE | --address ADDR) [--all]\n"
                 "                                        --all: also every watched address, with totals\n"
                 "  watch [--address A | --remove A]      watch-only addresses in wallet.conf (no key needed)\n"
                 "  transfer --network ID --connect HOST:PORT --key FILE --to ADDR --amount X\n"
                 "           [--asset P] [--fee X (1u)] [--memo TEXT] [--wait SECONDS] [--yes]\n"
                 "                                        pay X from any mix of main-chain primes (or only p P);\n"
                 "                                        shows the plan, asks (or --yes); a memo is public and\n"
                 "                                        permanent (at most parameter 80 bytes, 64 at the start)\n"
                 "  send-many --network ID --connect HOST:PORT --key FILE --file CSV [--fee X] [--asset P] [--memo TEXT]\n"
                 "           [--query PATH] [--dry-run] [--new-batch] [--yes] [--max-outputs N (100)]\n"
                 "                                        one address,amount per line (# comments); a rerun sends\n"
                 "                                        only lines not yet sent; writes CSV.report\n"
                 "  bulk-send --network ID --connect HOST:PORT --key FILE --to ADDR --amount X [--execute]\n"
                 "                                        v1's name: pay one receiver from any mix of primes\n"
                 "  history --query PATH --network ID (--key FILE | --address A) [--asset P] [--since DATE]\n"
                 "           [--page N] [--before CURSOR] [--json]\n"
                 "  tx HASH --query PATH --network ID [--key FILE] [--json]\n"
                 "  pending --query PATH --network ID --key FILE [--forget HASH]\n"
                 "  rewards --query PATH --network ID (--key FILE | --address A) [--since DATE] [--by day|kind] [--json]\n"
                 "  amounts: 2.5 is prime (6 decimals), 2500000u is micro-units; dates YYYY-MM-DD (UTC)\n"
                 "  defaults: ~/.primechain-next/wallet.conf (query, network, connect, key, passphrase-file, watch;\n"
                 "           PRIMECHAIN_NEXT_WALLET_CONF names another file)\n"
                 "  upgrade --network ID --connect HOST:PORT --key OLD --to ADDR [--fee F (1)] [--yes]\n"
                 "                                        move every main-chain holding of an old (ML-DSA only)\n"
                 "                                        key to a hybrid address; shows the plan, sends with --yes\n"
                 "  notes (M2, promissory notes; HEIGHT may be +N, blocks from now):\n"
                 "  note-issue --network ID --connect HOST:PORT --key FILE --to HOLDER --pay HEIGHT:X[,HEIGHT:X...]\n"
                 "           [--price X --out FILE] [--fee X] [--yes]\n"
                 "                                        promise HOLDER the payments; with a price the holder pays\n"
                 "                                        it and must co-sign: written to FILE for note-cosign\n"
                 "  note-endorse --network ID --connect HOST:PORT --query PATH --key FILE --note ID --to NEW [--recourse]\n"
                 "           [--price X --out FILE] [--fee X] [--yes]   pass a note you hold to NEW\n"
                 "  note-pay --network ID --connect HOST:PORT --key FILE --note ID --amount X [--fee X] [--yes]\n"
                 "                                        pay towards a note; the chain pays whoever holds it\n"
                 "  note-cosign --network ID --connect HOST:PORT --key FILE --file FILE [--yes]\n"
                 "                                        sign a priced issue or endorsement as the holder, and send\n"
                 "  notes --query PATH --network ID [--key FILE | --address A | --note ID] [--after ID] [--json]\n"
                 "                                        open notes you issued, hold or answer for, with what is due\n"
                 "  banks (M3; a deposit is a send to the bank's deposit address):\n"
                 "  bank-found --network ID --connect HOST:PORT --key FILE --founders YOU:X[,ADDR:X...]\n"
                 "           --deposit ADDR[,ADDR] --operations ADDR[,ADDR] [--name N] --out FILE [--fee X] [--yes]\n"
                 "                                        found a bank; every founder and role address co-signs FILE\n"
                 "  bank-cosign --network ID --connect HOST:PORT --key FILE --file FILE [--yes]\n"
                 "                                        sign a founding; the last co-signer sends it\n"
                 "  bank-redeem --network ID --connect HOST:PORT --key FILE --bank ID --amount X [--to PAYEE] [--yes]\n"
                 "                                        turn in deposits; the bank pays PAYEE (default you) in primes\n"
                 "  bank-settle --network ID --connect HOST:PORT --query PATH --key OPS --bank ID --redemption ID [--yes]\n"
                 "  bank-reserve --network ID --connect HOST:PORT --key OPS --bank ID --amount X [--yes]\n"
                 "  bank-release --network ID --connect HOST:PORT --key OPS --bank ID --amount X [--yes]\n"
                 "                                        take primes out of the reserve, down to parameter 62 of deposits\n"
                 "  bank-rate --network ID --connect HOST:PORT --key OPS --bank ID --rate PCT [--yes]\n"
                 "                                        set the yearly deposit rate; a cut applies after parameter 61 blocks\n"
                 "  fed-borrow --network ID --connect HOST:PORT --key OPS --bank ID --notes ID[,ID] --amount X [--yes]\n"
                 "                                        borrow from the Fed fund against notes you hold (the discount window)\n"
                 "  fed-repay --network ID --connect HOST:PORT --query PATH --key OPS --bank ID --loan ID [--yes]\n"
                 "  FX desk (BTC, USDT on Tron; --side is the customer's: buy or sell the currency):\n"
                 "  fx-quote --network ID --key OPS --bank ID --currency BTC|USDT --side buy|sell --primes X --amount N\n"
                 "           --until HEIGHT --out FILE        (the bank) sign a quote for a customer\n"
                 "  fx-buy --network ID --connect HOST:PORT --query PATH --key FILE --quote FILE [--yes]\n"
                 "                                        (customer) lock the quoted primes; the bank pays the currency\n"
                 "  fx-pay --network ID --connect HOST:PORT --key OPS --quote FILE --to ADDR --other-tx TXID [--yes]\n"
                 "                                        (the bank) pay primes for currency the customer sent (TXID)\n"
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
        if (!flag("all")) continue;
        std::size_t n = 0;
        const Amount t = mainTotal(*a, n);
        grand = *grand.add(t);
        std::cout << "total: " << primeText(t) << " P in " << n << " prime(s)" << (i ? " (watched)" : "") << "\n";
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

struct Line {                // one payment: an address and an amount (a line of a send-many file)
    Address to;
    Amount amount;
    std::size_t number{0};   // the line number in the file (0: not from a file)
};
struct Planned {
    Transfer t;
    std::vector<std::size_t> lines;  // the file lines it pays
};

// Plans transfers that pay `lines` from main-chain holdings, fewest assets first (largest holdings
// first), one fee per transfer, a line never split between transfers, at most `max_outputs` outputs
// and `max_inputs` assets per transfer. Transfer i gets nonces[i]. Empty with `error` if funds are short.
// The fee of a transfer comes from one holding (the engine takes it in one asset).
std::vector<Planned> plan(std::vector<wire::AccountHolding> hs, const std::vector<Line>& lines, const Amount& fee,
                          std::size_t max_outputs, std::size_t max_inputs, const std::vector<std::uint64_t>& nonces, const Address& me,
                          const std::string& asset_only, std::string& error) {
    std::vector<wire::AccountHolding> pool;
    for (const auto& h : hs)
        if (h.ring == 0 && h.amount != Amount(0) && (asset_only.empty() || h.asset.get_str() == asset_only)) pool.push_back(h);
    std::stable_sort(pool.begin(), pool.end(), [](const auto& x, const auto& y) { return y.amount < x.amount; });
    std::vector<Planned> out;
    std::size_t at = 0;  // the pool entry being spent
    struct Open {
        std::map<Integer, Amount> inputs;
        std::vector<TransferOutput> outputs;
        Integer fee_asset;
        std::vector<std::size_t> lines;
    };
    std::optional<Open> cur;
    auto take = [&](Amount want, std::vector<std::pair<Integer, Amount>>& got) {  // from the pool, in order
        while (want != Amount(0)) {
            while (at < pool.size() && pool[at].amount == Amount(0)) ++at;
            if (at >= pool.size()) return false;
            const Amount t = pool[at].amount < want ? pool[at].amount : want;
            pool[at].amount = *pool[at].amount.sub(t);
            want = *want.sub(t);
            got.emplace_back(pool[at].asset, t);
        }
        return true;
    };
    auto close = [&]() {
        if (!cur || cur->outputs.empty()) return;
        Planned p;
        p.t.network_id = opt("network");
        p.t.sender = me;
        for (const auto& [asset, amount] : cur->inputs) p.t.inputs.push_back({asset, amount});  // increasing asset order
        p.t.outputs = cur->outputs;
        p.t.fee_asset = cur->fee_asset;
        p.t.fee = fee;
        p.t.nonce = nonces.at(out.size());
        p.lines = cur->lines;
        out.push_back(std::move(p));
        cur.reset();
    };
    for (const auto& line : lines) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            const auto saved_pool = pool;
            const auto saved_at = at;
            const bool fresh = !cur;
            Open o = cur ? *cur : Open{};
            std::vector<std::pair<Integer, Amount>> got;
            if (fresh) {  // a new transfer pays its fee first, all from one holding (the largest that covers it)
                std::size_t j = at;
                while (j < pool.size() && pool[j].amount < fee) ++j;
                if (j >= pool.size()) { error = "no single holding left covers the fee"; return {}; }
                pool[j].amount = *pool[j].amount.sub(fee);
                o.fee_asset = pool[j].asset;
                o.inputs[o.fee_asset] = *o.inputs[o.fee_asset].add(fee);
            }
            if (!take(line.amount, got)) {
                error = "the holdings do not cover the payments and fees";
                return {};
            }
            for (const auto& [asset, amount] : got) {
                o.inputs[asset] = *o.inputs[asset].add(amount);
                o.outputs.push_back({asset, amount, line.to});
            }
            o.lines.push_back(line.number);
            if (o.outputs.size() <= max_outputs && o.inputs.size() <= max_inputs) {
                cur = std::move(o);
                break;
            }
            pool = saved_pool;  // does not fit: close the open transfer and put the line in a new one
            at = saved_at;
            if (fresh) { error = "one payment needs more than the limits of a transfer"; return {}; }
            close();
        }
    }
    close();
    return out;
}

void printPlan(const std::vector<Planned>& p, std::ostream& os) {
    for (const auto& x : p) {
        Amount total;
        std::map<Integer, Amount> by;
        for (const auto& o : x.t.outputs) {
            total = *total.add(o.amount);
            by[o.asset] = *by[o.asset].add(o.amount);
        }
        os << "  nonce " << x.t.nonce << ": " << x.t.outputs.size() << " outputs, " << primeText(total) << " P from";
        for (const auto& [asset, amount] : by) os << " p" << asset.get_str() << " (" << primeText(amount) << ")";
        os << ", fee " << x.t.fee.str() << "u from p" << x.t.fee_asset.get_str() << "\n";
    }
}

// The wallet's record of what it sent (t1b-commands.md, "sent.log"): next to the key, mode 0600, one
// line per transfer: "tx HASH NONCE TIME TO AMOUNT ASSET", and for send-many "line BATCH N HASH".
std::string sentLogPath() { return opt("key") + ".sent.log"; }

struct SentLog {
    struct Tx { std::string hash; std::uint64_t nonce{0}; bool forgotten{false}; };
    std::vector<Tx> txs;
    std::map<std::pair<std::string, std::size_t>, std::vector<std::string>> lines;  // (batch, line) -> every tx that carried it
    std::map<std::string, std::string> files;                          // file path -> batch
};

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
        } else if (kind == "forget") {
            std::string hash;
            ls >> hash;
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

// The fee option: at least 1u (the minimum fee, parameter 5, is checked by the validator).
bool feeArg(Amount& fee, std::string& error) {
    if (!parseAmount(opt("fee").empty() ? "1u" : opt("fee"), fee, error)) return false;
    if (fee == Amount(0)) { error = "the fee must be at least 1u"; return false; }
    return true;
}

std::string txHash(const Transfer& t) { return hex(sha3(encode(t))); }

// Included (its height), pending, or an error, from the follower's index.
enum class Seen { Included, Unknown, NoFollower };
Seen lookup(const std::string& hash, std::uint64_t& height, std::string& error) {
    Hash256 h{};
    Bytes raw;
    if (!unhex(hash, raw) || raw.size() != 32) { error = "not a transaction hash: " + hash; return Seen::NoFollower; }
    std::copy(raw.begin(), raw.end(), h.begin());
    bool refused = false;
    const auto a = ask(opt("query"), opt("network"), query::ItemRequest{h}, error, refused);
    if (a && std::holds_alternative<query::ItemAnswer>(*a)) {
        height = std::get<query::ItemAnswer>(*a).height;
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << "transfer: " << error << "\n"; return 2; }
    const SentLog log = readSentLog();
    auto p = plan(a->holdings, {Line{to, amount, 0}}, fee, 1000, number("max-inputs", 256), freeNonces(*a, log, 1), me, opt("asset"),
                  error);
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << "bulk-send: " << error << "\n"; return 2; }
    auto p = plan(a->holdings, {Line{opt("to"), amount, 0}}, fee, 1000, number("max-inputs", 256), freeNonces(*a, readSentLog(), 1), me,
                  "", error);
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
    const auto a = conn.account(me, 10, error);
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
        p = plan(a->holdings, todo, fee, number("max-outputs", 100), number("max-inputs", 256), freeNonces(*a, log, todo.size()), me, opt("asset"),
                 error);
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
                      << jsonText(query::eventKindName(e.event.kind)) << ",\"asset\":" << jsonText(query::assetText(e.event.asset))
                      << ",\"amount\":\"" << sign << e.event.amount.str() << "\",\"balance\":\"" << e.balance.str() << "\""
                      << (e.event.ref == query::RefKind::Item ? ",\"item\":\"" + hex(e.event.item) + "\"" : "")
                      << (e.memo.empty() ? "" : ",\"memo\":" + jsonText(std::string(e.memo.begin(), e.memo.end()))) << "}\n";
            continue;
        }
        std::cout << isoDay(t) << "  h " << e.event.height << "  " << query::eventKindName(e.event.kind) << "  " << sign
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
            std::cout << "{\"hash\":\"" << hash << "\",\"state\":\"included\",\"height\":" << it.height << ",\"position\":" << it.position
                      << ",\"kind\":" << jsonText(query::itemKindName(it.kind))
                      << (it.memo.empty() ? "" : ",\"memo\":" + jsonText(std::string(it.memo.begin(), it.memo.end()))) << "}\n";
            return 0;
        }
        std::cout << "included: height " << it.height << ", position " << it.position << ", " << query::itemKindName(it.kind) << "\n";
        if (!it.memo.empty()) std::cout << "memo: \"" << std::string(it.memo.begin(), it.memo.end()) << "\"\n";
        for (const auto& e : it.events)
            std::cout << "  " << e.address << "  " << query::eventKindName(e.kind) << "  " << (e.negative ? "-" : "+")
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
    for (const auto& t : log.txs) {
        if (t.forgotten) continue;
        std::uint64_t height = 0;
        const Seen s = lookup(t.hash, height, error);
        if (s == Seen::NoFollower) { std::cerr << "pending: " << error << "\n"; return 2; }
        if (s == Seen::Included) continue;
        ++waiting;
        std::cout << "nonce " << t.nonce << "  " << t.hash << "  pending\n";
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
    if (!isHybridAddress(to)) {
        std::cerr << "upgrade: --to must be a hybrid (" << kHybridAddressPrefix << ") address; make one with keygen\n";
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


// ---------------------------------------------------------------- notes (M2)

const char* noteKindName(NoteKind k) { return k == NoteKind::Issue ? "issue" : k == NoteKind::Endorse ? "endorse" : "pay"; }

// Money of `amount` from main-chain holdings (largest first), as note money (increasing asset order); with
// `fee`, the fee asset too (one holding covers it). Empty with `error` if the holdings are short.
bool planMoney(const wire::Account& a, const Amount& amount, const Amount& fee, std::vector<NoteMoney>& money, Integer& fee_asset,
               std::string& error) {
    money.clear();
    if (amount == Amount(0)) {  // only a fee: the largest holding that covers it
        const wire::AccountHolding* best = nullptr;
        for (const auto& h : a.holdings)
            if (h.ring == 0 && !(h.amount < fee) && (!best || best->amount < h.amount)) best = &h;
        if (!best) { error = "no single holding covers the fee"; return false; }
        fee_asset = best->asset;
        return true;
    }
    auto p = plan(a.holdings, {Line{"-", amount, 0}}, fee, 1, kMaxNoteMoney, {1}, a.address, opt("asset"), error);
    if (p.size() != 1) {
        if (error.empty()) error = "the holdings do not cover " + primeText(amount) + " P";
        return false;
    }
    std::map<Integer, Amount> by;
    for (const auto& o : p[0].t.outputs) by[o.asset] = *by[o.asset].add(o.amount);
    for (const auto& [asset, x] : by) money.push_back({asset, x});
    fee_asset = p[0].t.fee_asset;
    return true;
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
    for (const auto& p : n.schedule) os << "  pays " << primeText(p.amount) << " P at height " << p.height << "\n";
    if (!n.holder.empty()) os << "  " << (n.kind == NoteKind::Issue ? "to holder " : "to new holder ") << n.holder
                              << (n.recourse ? " (with recourse: you answer if the issuer does not pay)" : "") << "\n";
    if (!n.money.empty())
        os << "  " << (n.kind == NoteKind::Pay ? "payment " : "price, paid by the holder, ") << primeText(moneyTotal(n.money)) << " P from "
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
    const bool cosign = !n.money.empty() && n.kind != NoteKind::Pay;
    if (cosign) {
        const std::string out = opt("out");
        if (out.empty()) { std::cerr << what << ": a price needs --out FILE (the holder co-signs it with note-cosign)\n"; return 64; }
        std::ofstream f(out, std::ios::trunc);
        f << hex(encode(n)) << "\n";
        if (!f.flush()) { std::cerr << what << ": cannot write " << out << "\n"; return 1; }
        std::cout << "signed; give " << out << " to the holder " << n.holder << " for note-cosign"
                  << (n.kind == NoteKind::Issue ? "; the note ID will be " + hex(noteId(n)) : std::string()) << "\n";
    }
    const std::string hash = hex(sha3(encode(n)));
    std::ostringstream rec;
    rec << "tx " << hash << " " << n.nonce << " " << static_cast<std::uint64_t>(std::time(nullptr)) << " note-" << noteKindName(n.kind)
        << " " << moneyTotal(n.money).str() << " " << n.fee_asset.get_str() << "\n";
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    NoteTx n;
    n.network_id = opt("network");
    n.kind = kind;
    n.signer = me;
    n.fee = fee;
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
    if (kind != NoteKind::Pay) {
        n.holder = opt("to");
        n.recourse = kind == NoteKind::Endorse && flag("recourse");
        if (n.holder.empty()) { std::cerr << what << ": --to HOLDER is needed\n"; return 64; }
    }
    Amount price;
    if (kind == NoteKind::Pay) {
        if (!parseAmount(opt("amount"), amount, error) || amount == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        if (!planMoney(*a, amount, fee, n.money, n.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    } else {
        Integer ignored;
        if (!planMoney(*a, Amount(0), fee, n.money, n.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        if (!opt("price").empty()) {  // paid from the holder's holdings (public balances)
            if (!parseAmount(opt("price"), price, error) || price == Amount(0)) { std::cerr << what << ": bad --price\n"; return 64; }
            const auto ha = conn.account(n.holder, 10, error);
            if (!ha) { std::cerr << what << ": " << error << "\n"; return 2; }
            if (!planMoney(*ha, price, Amount(0), n.money, ignored, error)) { std::cerr << what << ": the holder: " << error << "\n"; return 1; }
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
    const auto a = conn.account(me, 10, error);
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
    if (!confirm("note-cosign")) return 1;
    if (!a->key_registered) n.holder_key = k.public_key;
    auto sig = signWithKey(k.secret_key, noteSigningPayload(n), error);
    if (!sig) { std::cerr << "note-cosign: " << error << "\n"; return 1; }
    n.holder_signature = *sig;
    const auto r = conn.submit(n, 10, error);
    if (!r) { std::cerr << "note-cosign: " << error << "\n"; return 1; }
    std::cout << hex(sha3(encode(n))) << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")")
              << (n.kind == NoteKind::Issue ? "\nnote ID " + hex(noteId(n)) : std::string()) << std::endl;
    return r->code == wire::ResultCode::Accepted ? 0 : 1;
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
        const auto& [id, n] = a->notes[i];
        const auto total = noteTotal(n.schedule);
        const auto next = noteNextPayment(n);
        const Amount overdue = noteOverdueAmount(n, a->height);
        const std::string role = n.issuer == q.address ? "you owe" : n.holder == q.address ? "owed to you" : q.address.empty() ? "" : "you answer (recourse)";
        if (json) {
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(id) << "\",\"issuer\":" << jsonString(n.issuer) << ",\"holder\":"
                      << jsonString(n.holder) << ",\"total\":\"" << (total ? total->str() : "0") << "\",\"paid\":\"" << n.paid.str()
                      << "\",\"overdue\":\"" << overdue.str() << "\",\"next_height\":" << (next ? next->height : 0) << ",\"next_amount\":\""
                      << (next ? next->amount.str() : "0") << "\",\"issued\":" << n.issued << ",\"recourse\":[";
            for (std::size_t j = 0; j < n.recourse.size(); ++j) std::cout << (j ? "," : "") << jsonString(n.recourse[j]);
            std::cout << "]}";
        } else {
            std::cout << hex(id) << (role.empty() ? "" : "  " + role) << "\n  issuer " << n.issuer << "\n  holder " << n.holder << "\n  "
                      << primeText(total ? *total : Amount{}) << " P in " << n.schedule.size() << " payment(s), paid "
                      << primeText(n.paid) << " P";
            if (next) std::cout << "; next " << primeText(next->amount) << " P at height " << next->height;
            if (overdue != Amount(0)) std::cout << "; OVERDUE " << primeText(overdue) << " P";
            std::cout << "\n";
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

// A bank's quote (off chain; the trade names its hash): signed with an operations key.
struct FxQuote {
    std::string network;
    Hash256 bank{};
    std::uint64_t currency{0};
    std::uint64_t side{0};
    Amount primes;
    Amount other;
    std::uint64_t until{0};
    Address signer;
    Bytes key;
    Bytes signature;
};

Bytes quotePayload(const FxQuote& q) {
    Writer w;
    w.text("primechain-next/fx-quote");
    w.text(q.network);
    w.hash(q.bank);
    w.varint(q.currency);
    w.varint(q.side);
    w.amount(q.primes);
    w.amount(q.other);
    w.varint(q.until);
    w.text(q.signer);
    return w.data();
}

Bytes encodeQuote(const FxQuote& q) {
    Writer w;
    w.raw(quotePayload(q));
    w.bytes(q.key);
    w.bytes(q.signature);
    return w.data();
}

bool readQuote(const std::string& file, FxQuote& q, std::string& error) {
    std::ifstream f(file);
    std::string text;
    std::getline(f, text);
    Bytes raw;
    if (!unhex(text, raw)) { error = file + ": not a quote file"; return false; }
    Reader r(raw, 64);
    std::string tag;
    if (!r.text(tag, 64) || tag != "primechain-next/fx-quote" || !r.text(q.network, 256) || !r.hash(q.bank) || !r.varint(q.currency) ||
        !r.varint(q.side) || !r.amount(q.primes) || !r.amount(q.other) || !r.varint(q.until) || !r.text(q.signer, 256) ||
        !r.bytes(q.key, 1 << 14) || !r.bytes(q.signature, 1 << 14) || !r.done()) {
        error = file + ": not a quote file";
        return false;
    }
    if (!fxCurrencyKnown(q.currency) || (q.side != kFxCustomerBuys && q.side != kFxCustomerSells)) { error = file + ": unknown currency or side"; return false; }
    if (addressOfKey(q.key) != q.signer || !verifyWithKey(q.key, quotePayload(q), q.signature)) {
        error = file + ": the quote's signature does not verify";
        return false;
    }
    if (q.network != opt("network")) { error = file + ": a quote for another network"; return false; }
    return true;
}

Hash256 quoteId(const FxQuote& q) { return sha3(encodeQuote(q)); }

// Basis points as a percentage: 250 -> "2.50%".
std::string rateText(std::uint64_t bp) {
    std::ostringstream o;
    o << bp / 100 << "." << (bp % 100 < 10 ? "0" : "") << bp % 100 << "%";
    return o.str();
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
            os << "  founder " << f.address << " puts in " << primeText(moneyTotal(f.contribution)) << " P (shares by contribution)\n";
        for (const auto& r : b.roles)
            os << "  " << (r.role == BankRole::Deposit ? "deposit address " : "operations address ") << r.address << "\n";
        os << "  bank ID will be " << hex(bankId(b)) << "\n";
        return;
    }
    os << "  bank " << hex(b.bank) << "\n";
    if (b.kind == BankKind::Redeem) os << "  redeem " << primeText(b.amount) << " P of deposits, paid to " << b.payee << "\n";
    if (b.kind == BankKind::Settle) os << "  pay redemption " << hex(b.redemption) << ": " << primeText(moneyTotal(b.money)) << " P\n";
    if (b.kind == BankKind::Reserve) os << "  move " << primeText(moneyTotal(b.money)) << " P into the reserve account\n";
    if (b.kind == BankKind::Release) os << "  take " << primeText(moneyTotal(b.money)) << " P out of the reserve account\n";
    if (b.kind == BankKind::Rate) os << "  set the deposit rate to " << rateText(b.rate) << " a year (a cut applies after parameter 61 blocks)\n";
    if (b.kind == BankKind::Borrow) {
        os << "  borrow " << primeText(b.amount) << " P from the Fed fund, pledging:\n";
        for (const auto& n : b.notes) os << "    note " << hex(n) << "\n";
        os << "  loan ID will be " << hex(fedLoanId(b)) << "\n";
    }
    if (b.kind == BankKind::Repay) os << "  repay Fed loan " << hex(b.loan) << ": " << primeText(moneyTotal(b.money)) << " P\n";
    if (b.kind == BankKind::FxTrade) {
        if (b.side == kFxCustomerBuys)
            os << "  buy " << coinText(b.other_amount, b.currency) << " " << fxCurrencyName(b.currency) << " for "
               << primeText(moneyTotal(b.money)) << " P, locked until the bank pays (trade ID " << hex(fxTradeId(b)) << ")\n";
        else
            os << "  pay " << primeText(moneyTotal(b.money)) << " P to " << b.payee << " for " << coinText(b.other_amount, b.currency) << " "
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    BankTx b;
    b.network_id = opt("network");
    b.kind = kind;
    b.signer = me;
    b.fee = fee;
    b.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    if (kind != BankKind::Found && !hashArg("bank", b.bank, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    Integer ignored;
    switch (kind) {
    case BankKind::Found: {
        // --founders ADDR:X[,ADDR:X...]: the first is you; each contribution is planned from that founder's holdings.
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
            const auto fa = conn.account(f.address, 10, error);
            if (!fa) { std::cerr << what << ": " << error << "\n"; return 2; }
            // The first founder (you) pays the fee too: planned together, so one holding is not counted twice.
            const bool mine = b.founders.empty();
            if (!planMoney(*fa, x, mine ? fee : Amount(0), f.contribution, mine ? b.fee_asset : ignored, error)) {
                std::cerr << what << ": " << f.address << ": " << error << "\n";
                return 1;
            }
            b.founders.push_back(std::move(f));
        }
        if (b.founders.empty() || b.founders.front().address != me) {
            std::cerr << what << ": --founders must start with you (" << me << ")\n";
            return 64;
        }
        for (const auto& d : addressList(opt("deposit"))) b.roles.push_back({BankRole::Deposit, d});
        for (const auto& o : addressList(opt("operations"))) b.roles.push_back({BankRole::Operations, o});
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
        if (!planMoney(*a, Amount(0), fee, b.money, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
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
        if (!planMoney(*a, r->redemption.amount, fee, b.money, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Reserve: {
        Amount x;
        if (!parseAmount(opt("amount"), x, error) || x == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        if (!planMoney(*a, x, fee, b.money, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Release: {
        // The money comes out of the reserve account: planned from its holdings; the fee from yours.
        Amount x;
        if (!parseAmount(opt("amount"), x, error) || x == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        const auto ra = conn.account(reserveAddress(b.bank), 10, error);
        if (!ra) { std::cerr << what << ": " << error << "\n"; return 2; }
        if (!planMoney(*ra, x, Amount(0), b.money, ignored, error)) { std::cerr << what << ": reserve account: " << error << "\n"; return 1; }
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), fee, none, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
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
        if (!planMoney(*a, Amount(0), fee, none, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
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
        std::cout << "  owed to the Fed: " << primeText(l->loan.owed) << " P, due by height " << l->loan.due << "\n";
        if (!planMoney(*a, l->loan.owed, fee, b.money, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Rate: {
        if (!parseRate(opt("rate"), b.rate)) { std::cerr << what << ": --rate PCT is needed (0 to 100, two decimals at most)\n"; return 64; }
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), fee, none, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    }
    std::cout << what << ":\n";
    printBankTx(b, std::cout);
    if (!confirm(what)) return 1;
    return finishBank(b, k, a->key_registered, conn, what);
}

// A co-signer of a founding signs the file; the last one sends it.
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << "bank-cosign: " << error << "\n"; return 2; }
    std::cout << "bank-cosign: you sign this founding";
    for (const auto& fd : b.founders)
        if (fd.address == me) std::cout << " and put in " << primeText(moneyTotal(fd.contribution)) << " P";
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
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    BankTx b;
    b.network_id = opt("network");
    b.signer = me;
    b.fee = fee;
    b.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    std::vector<NoteMoney> none;
    if (what == "fx-buy" || what == "fx-pay") {
        if (what == "fx-buy" && q.side != kFxCustomerBuys) { std::cerr << what << ": this quote is for the customer selling\n"; return 64; }
        if (what == "fx-pay" && q.side != kFxCustomerSells) { std::cerr << what << ": this quote is for the customer buying\n"; return 64; }
        if (what == "fx-buy" && a->height > q.until) { std::cerr << what << ": the quote expired at height " << q.until << "\n"; return 1; }
        if (what == "fx-pay" && a->height > q.until) {
            std::cerr << what << ": the quote expired at height " << q.until << " (the customer chooses a refund or a new quote)\n";
            return 1;
        }
        if (what == "fx-buy") {  // the quote must come from an operations address of the bank
            query::BanksRequest bq;
            bq.bank = q.bank;
            const auto ans = askBanks(bq, error);
            if (!ans || ans->banks.empty()) { std::cerr << what << ": cannot look up the bank: " << error << "\n"; return 2; }
            bool ops = false;
            for (const auto& r : ans->banks.front().roles) ops |= r.role == BankRole::Operations && r.address == q.signer;
            if (!ops) { std::cerr << what << ": the quote is not signed by an operations address of this bank\n"; return 1; }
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
        if (!planMoney(*a, q.primes, fee, b.money, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    } else if (what == "fx-fill" || what == "fx-refund") {
        b.kind = BankKind::FxFill;
        if (!hashArg("bank", b.bank, error) || !hashArg("trade", b.trade, error)) { std::cerr << what << ": needs --bank ID --trade ID\n"; return 64; }
        if (what == "fx-fill" && !hashArg("other-tx", b.other_tx, error)) { std::cerr << what << ": needs --other-tx TXID\n"; return 64; }
        if (!planMoney(*a, Amount(0), fee, none, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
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
        if (!planMoney(*a, Amount(0), fee, none, b.fee_asset, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    }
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
        std::cout << "{\"height\":" << a->height << ",\"bank\":\"" << hex(b.id) << "\,\"disputes\":" << b.fx_disputes << ",\"unverified_claims\":" << b.fx_claims << ",\"positions\":[";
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
                      << primeText(moneyTotal(l.money)) << "\",\"stage\":\"" << stage(l) << "\",\"due\":" << l.due << "}";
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
        std::cout << "],\"discount_rate_bp\":" << a->discount_rate << ",\"interbank_rate_bp\":" << a->interbank_rate << ",\"loans\":[";
        for (std::size_t i = 0; i < a->loans.size(); ++i) {
            const auto& e = a->loans[i];
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(e.id) << "\",\"bank\":\"" << hex(e.loan.bank) << "\",\"borrower\":\""
                      << e.loan.borrower << "\",\"owed\":\"" << primeText(e.loan.owed) << "\",\"due\":" << e.loan.due
                      << ",\"notes\":" << e.loan.notes.size() << "}";
        }
        std::cout << "],\"more\":" << (a->more ? "true" : "false") << "}\n";
        return 0;
    }
    std::cout << "discount rate (a Fed loan now): " << rateText(a->discount_rate) << " a year; interbank rate: "
              << (a->interbank_rate ? rateText(a->interbank_rate) : std::string("none yet")) << "\n";
    for (const auto& e : a->loans)
        std::cout << "Fed loan " << hex(e.id) << ": " << primeText(e.loan.owed) << " P owed by " << e.loan.borrower << ", due by height "
                  << e.loan.due << (e.loan.due < a->height ? " (OVERDUE)" : "") << ", " << e.loan.notes.size() << " note(s) pledged\n";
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
            name == "all" || name == "recourse") {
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
        if (command == "watch") return watch();
        if (command == "address" && !opt("key").empty()) {
            Bytes pub;
            std::string error;
            if (!readPublicKey(opt("key"), pub, error)) { std::cerr << error << "\n"; return 1; }
            std::cout << addressOfKey(pub) << "\n";
            return 0;
        }
        if (command == "banks") return banksList();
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
        if (opt("network").empty() || opt("connect").empty()) return usage();
        if (command == "balance") return balance();
        if (command == "transfer") return transfer();
        if (command == "upgrade") return upgrade();
        if (command == "send-many") return sendMany();
        if (command == "bulk-send") return bulkSend();
        if (command == "note-issue") return noteCommand(NoteKind::Issue);
        if (command == "note-endorse") return noteCommand(NoteKind::Endorse);
        if (command == "note-pay") return noteCommand(NoteKind::Pay);
        if (command == "note-cosign") return noteCosign();
        if (command == "bank-found") return bankCommand(BankKind::Found);
        if (command == "bank-redeem") return bankCommand(BankKind::Redeem);
        if (command == "bank-settle") return bankCommand(BankKind::Settle);
        if (command == "bank-reserve") return bankCommand(BankKind::Reserve);
        if (command == "bank-release") return bankCommand(BankKind::Release);
        if (command == "bank-rate") return bankCommand(BankKind::Rate);
        if (command == "fed-borrow") return bankCommand(BankKind::Borrow);
        if (command == "fed-repay") return bankCommand(BankKind::Repay);
        if (command == "fx-quote") return fxQuote();
        if (command == "fx-buy" || command == "fx-pay" || command == "fx-fill" || command == "fx-refund" || command == "fx-dispute")
            return fxCommand(command);
        if (command == "fx-orders") return fxOrders();
        if (command == "bank-cosign") return bankCosign();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
