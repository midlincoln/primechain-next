// T1b: the reference explorer, primechain-next-explorer (docs/t1b-commands.md, "Explorer").
//
// Every answer comes from the asker's own follower, over its query socket (T1a, DIR/query.sock): the
// follower keeps the index; this program only asks and prints. Like the wallet it links the shared
// library and the small client, never validator code (rule 3).
//
// Times are the follower's local clock when it applied each block (blocks carry no time, D9): they are
// approximate and shown as such.
#include "client.hpp"

#include "primechain_next/checkpoint.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/query.hpp"
#include "primechain_next/wire.hpp"

#include <algorithm>
#include <fstream>
#include <ctime>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <vector>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

int usage() {
    std::cerr << "usage: primechain-next-explorer <command> [args] --query PATH --network ID [--json]\n"
                 "  status                     network, height, tip, frontier, last prime, blocks per hour and day,\n"
                 "                             validators, the follower's index\n"
                 "  latest [N]                 the last N blocks (10; at most 1,000)\n"
                 "  block H|HASH [--full]      one block; --full adds every range, transfer, vote, ring item and note\n"
                 "  note ID                    an open note (M2): issuer, holder, schedule, paid, overdue\n"
                 "  bank ID                    a bank (M3): state, capital, owners, roles, deposits, redemptions\n"
                 "  prime P                    the block that closed with P, its provider and witness\n"
                 "  factor N                   the factorization of N from the divisors recorded on the chain\n"
                 "  pratt P                    the full Pratt certificate of P, checked before it is shown\n"
                 "  address A                  balances, first and last activity, totals, rewards\n"
                 "  validators                 the active set, payout addresses, epoch, open proposals\n"
                 "  pool                       the fee pool per asset, the last and next distribution\n"
                 "  miners [--since DATE] [--blocks N (1000)]   top providers by ranges and primes, with rewards\n"
                 "  export --from H --to H     JSON lines, one block per line\n"
                 "  checkpoint FILE...         observers' signed checkpoints (checkpoints.log): signatures, and\n"
                 "                             agreement with each other and with your follower's chain\n"
                 "  defaults: ~/.primechain-next/wallet.conf (query, network); dates YYYY-MM-DD (UTC)\n"
                 "  times are the follower's local clock when it applied each block: approximate\n";
    return 64;
}

std::map<std::string, std::string> g;
std::vector<std::string> args;  // positional arguments after the command

std::string opt(const std::string& k) { return g.count(k) ? g.at(k) : ""; }
bool flag(const std::string& k) { return opt(k) == "1"; }
bool json() { return flag("json"); }

bool wholeNumber(const std::string& s, std::uint64_t& out) {
    if (s.empty() || s.size() > 19 || !std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); })) return false;
    out = std::stoull(s);
    return true;
}
bool integerArg(const std::string& s, Integer& out) {
    if (s.empty() || s.size() > 160 || !std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); })) return false;
    out = Integer(s);
    return true;
}

// Asks the follower; prints the failure and gives the exit code (1 refused or not found, 2 unreachable).
template <class A>
std::optional<A> askFor(const query::Request& r, int& rc) {
    std::string error;
    bool refused = false;
    const auto a = ask(opt("query"), opt("network"), r, error, refused);
    if (a) {
        if (const auto* x = std::get_if<A>(&*a)) return *x;
        error = "the follower answered with the wrong type";
    }
    std::cerr << "explorer: " << error << "\n";
    rc = refused ? 1 : 2;
    return std::nullopt;
}

std::string isoTime(std::uint64_t unix) {
    if (!unix) return "(no local time)";
    const std::time_t t = static_cast<std::time_t>(unix);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}
std::uint64_t parseDate(const std::string& d) {
    std::tm tm{};
    if (d.empty() || !strptime(d.c_str(), "%Y-%m-%d", &tm)) return 0;
    return static_cast<std::uint64_t>(timegm(&tm));
}

std::string js(const std::string& s) { return jsonString(s); }
std::string js(const Integer& n) { return "\"" + n.get_str() + "\""; }
std::string js(const Amount& a) { return "\"" + a.str() + "\""; }
std::string js(const Hash256& h) { return "\"" + hex(h) + "\""; }
std::string memoText(const Bytes& m) { return std::string(m.begin(), m.end()); }
// The memo as JSON fields: "memo" (text) when it is valid UTF-8, else "memo_hex".
std::string memoJson(const Bytes& m) {
    if (m.empty()) return "";
    const std::string t = memoText(m);
    return validUtf8(t) ? ",\"memo\":" + js(t) : ",\"memo_hex\":\"" + hex(m) + "\"";
}

std::string factorText(const std::vector<std::pair<Integer, std::uint64_t>>& fs) {
    std::string o;
    for (const auto& [q, e] : fs) {
        if (!o.empty()) o += " · ";
        o += q.get_str() + (e > 1 ? "^" + std::to_string(e) : "");
    }
    return o.empty() ? "1" : o;
}

std::string summaryJson(const query::BlockSummary& b) {
    std::ostringstream o;
    o << "{\"height\":" << b.height << ",\"hash\":" << js(b.hash) << ",\"local_time\":" << b.local_time << ",\"prime\":" << js(b.prime)
      << ",\"provider\":" << js(b.provider) << ",\"ranges\":" << b.ranges << ",\"transfers\":" << b.transfers
      << ",\"governance\":" << b.governance << ",\"ring_commits\":" << b.ring_commits << ",\"ring_payees\":" << b.ring_payees
      << ",\"ring_reveals\":" << b.ring_reveals;
    if (b.has_span) o << ",\"span\":[" << js(b.span_start) << "," << js(b.span_end) << "]";
    o << "}";
    return o.str();
}

// ---------------------------------------------------------------- status

int status() {
    int rc = 0;
    const auto s = askFor<query::StatusAnswer>(query::StatusRequest{}, rc);
    if (!s) return rc;
    wire::Header h;
    h.type = static_cast<std::uint8_t>(wire::Type::Status);
    h.body_bytes = static_cast<std::uint32_t>(s->status.size());
    wire::Message m;
    std::string error;
    const auto ctx = wire::makeContext(opt("network"), wire::kPublicPort, defaultParameters());
    std::optional<wire::Status> st;
    if (!s->status.empty() && wire::decodeBody(h, s->status, ctx, m, error) == wire::Refusal::None)
        if (const auto* x = std::get_if<wire::Status>(&m)) st = *x;
    const auto latest = askFor<query::LatestAnswer>(query::LatestRequest{query::kMaxPage}, rc);
    if (!latest) return rc;
    const auto vals = askFor<query::ValidatorsAnswer>(query::ValidatorsRequest{}, rc);
    if (!vals) return rc;
    const std::uint64_t now = static_cast<std::uint64_t>(std::time(nullptr));  // the follower runs on this machine: same clock
    std::uint64_t hour = 0, day = 0;
    for (const auto& b : latest->blocks) {
        if (!b.local_time || !now) continue;
        if (b.local_time + 3600 > now) ++hour;
        if (b.local_time + 86400 > now) ++day;
    }
    const bool day_complete = latest->blocks.size() < query::kMaxPage || (latest->blocks.back().local_time + 86400 <= now);
    const query::BlockSummary* last = latest->blocks.empty() ? nullptr : &latest->blocks.front();
    if (json()) {
        std::cout << "{\"network\":" << js(opt("network"));
        if (st)
            std::cout << ",\"height\":" << st->height << ",\"tip\":" << js(st->tip) << ",\"chain_frontier\":" << js(st->chain_frontier)
                      << ",\"accepted_frontier\":" << js(st->accepted_frontier) << ",\"build\":" << js(st->build);
        if (last) std::cout << ",\"last_prime\":" << js(last->prime) << ",\"provider\":" << js(last->provider) << ",\"time\":" << last->local_time;
        std::cout << ",\"blocks_last_hour\":" << hour << ",\"blocks_last_day\":" << day << (day_complete ? "" : ",\"blocks_last_day_partial\":true")
                  << ",\"validators_active\":" << vals->validators.size() << ",\"epoch\":" << vals->epoch
                  << ",\"index_height\":" << s->index_height << ",\"index_bytes\":" << s->index_bytes
                  << ",\"index_stopped\":" << js(s->stopped) << "}\n";
        return 0;
    }
    std::cout << "network      " << opt("network") << "\n";
    if (st) {
        std::cout << "height       " << st->height << "\n"
                  << "tip          " << hex(st->tip) << "\n"
                  << "frontier     " << st->chain_frontier.get_str() << " (chain), " << st->accepted_frontier.get_str()
                  << " (accepted in the open block)\n"
                  << "build        " << st->build << "\n";
    }
    if (last)
        std::cout << "last prime   " << last->prime.get_str() << " at h " << last->height << " by "
                  << (last->provider.empty() ? "(genesis)" : last->provider) << ", " << isoTime(last->local_time) << "\n";
    if (last && last->local_time && now > last->local_time + 600)
        std::cout << "WARNING      no new block for " << (now - last->local_time) / 60 << " min\n";
    std::cout << "blocks       " << hour << " in the last hour, " << day << (day_complete ? "" : "+") << " in the last day\n"
              << "validators   " << vals->validators.size() << " active, epoch " << vals->epoch << "\n"
              << "index        height " << s->index_height << ", " << (s->index_bytes >> 20) << " MB"
              << (s->stopped.empty() ? "" : ", STOPPED: " + s->stopped) << "\n"
              << "(times: the follower's local clock, approximate)\n";
    return 0;
}

// ---------------------------------------------------------------- blocks

int latest() {
    std::uint64_t n = 10;
    if (!args.empty() && !wholeNumber(args[0], n)) return usage();
    int rc = 0;
    const auto a = askFor<query::LatestAnswer>(query::LatestRequest{n}, rc);
    if (!a) return rc;
    for (const auto& b : a->blocks) {
        if (json()) { std::cout << summaryJson(b) << "\n"; continue; }
        std::cout << "h " << b.height << "  " << isoTime(b.local_time) << "  prime " << b.prime.get_str() << "  by "
                  << (b.provider.empty() ? "(genesis)" : b.provider) << "  " << b.ranges << " ranges, " << b.transfers << " transfers"
                  << (b.governance ? ", " + std::to_string(b.governance) + " votes" : "") << "\n";
    }
    return 0;
}

std::optional<query::BlockRequest> blockRequest(const std::string& which) {
    query::BlockRequest r;
    std::uint64_t h = 0;
    if (wholeNumber(which, h)) {
        r.height = h;
        return r;
    }
    Bytes raw;
    if (!unhex(which, raw) || raw.size() != 32) return std::nullopt;
    std::copy(raw.begin(), raw.end(), r.hash.begin());
    return r;
}

std::string transferJson(const Transfer& t) {
    std::ostringstream o;
    o << "{\"hash\":" << js(sha3(encode(t))) << ",\"sender\":" << js(t.sender) << ",\"nonce\":" << t.nonce << ",\"fee\":" << js(t.fee)
      << ",\"fee_asset\":" << js(t.fee_asset) << ",\"outputs\":[";
    for (std::size_t i = 0; i < t.outputs.size(); ++i)
        o << (i ? "," : "") << "{\"receiver\":" << js(t.outputs[i].receiver) << ",\"asset\":" << js(t.outputs[i].asset)
          << ",\"amount\":" << js(t.outputs[i].amount) << "}";
    o << "]";
    o << memoJson(t.memo) << "}";
    return o.str();
}

const char* noteKindText(NoteKind k) {
    return k == NoteKind::Issue ? "issue" : k == NoteKind::Endorse ? "endorse" : k == NoteKind::Pay ? "pay" : "claim";
}
const char* bankKindText(BankKind k) {
    return k == BankKind::Found ? "found" : k == BankKind::Redeem ? "redeem" : k == BankKind::Settle ? "settle" : k == BankKind::Reserve ? "reserve"
         : k == BankKind::Release ? "release" : k == BankKind::Rate ? "rate" : k == BankKind::Borrow ? "fed-borrow" : k == BankKind::Repay ? "fed-repay"
         : k == BankKind::FxTrade ? "fx-trade" : k == BankKind::FxFill ? "fx-fill" : k == BankKind::Service ? "service" : "fx-dispute";
}

const char* refusedSectionText(RefusedSection s) {
    return s == RefusedSection::Transfers ? "transfer" : s == RefusedSection::RingCommits ? "ring-commit" : s == RefusedSection::Notes ? "note" : "bank";
}

std::string blockJson(const query::BlockAnswer& a, const Block& b) {
    std::ostringstream o;
    std::string s = summaryJson(a.summary);
    s.pop_back();
    o << s;
    if (b.prime) o << ",\"witness\":" << js(b.prime->witness);
    o << ",\"range_list\":[";
    for (std::size_t i = 0; i < b.ranges.size(); ++i)
        o << (i ? "," : "") << "{\"provider\":" << js(b.ranges[i].provider) << ",\"start\":" << js(b.ranges[i].accepted_start)
          << ",\"end\":" << js(b.ranges[i].end) << "}";
    o << "],\"transfer_list\":[";
    for (std::size_t i = 0; i < b.transfers.size(); ++i) o << (i ? "," : "") << transferJson(b.transfers[i]);
    o << "],\"new_key_list\":[";
    for (std::size_t i = 0; i < b.new_keys.size(); ++i) o << (i ? "," : "") << js(b.new_keys[i].address);
    o << "],\"governance_list\":[";
    for (std::size_t i = 0; i < b.governance.size(); ++i)
        o << (i ? "," : "") << "{\"kind\":" << js(std::string(b.governance[i].kind == GovernanceTxKind::Vote ? "vote" : "ready"))
          << ",\"proposal\":" << js(proposalId(b.governance[i].proposal)) << "}";
    o << "],\"ring_commit_list\":[";
    for (std::size_t i = 0; i < b.ring_commits.size(); ++i)
        o << (i ? "," : "") << "{\"discoverer\":" << js(b.ring_commits[i].discoverer) << ",\"commitment\":" << js(b.ring_commits[i].commitment)
          << ",\"deposit_asset\":" << js(b.ring_commits[i].deposit_asset) << ",\"deposit\":" << js(b.ring_commits[i].deposit) << "}";
    o << "],\"ring_payee_list\":[";
    for (std::size_t i = 0; i < b.ring_payees.size(); ++i)
        o << (i ? "," : "") << "{\"ring\":" << b.ring_payees[i].ring << ",\"payee\":" << js(b.ring_payees[i].payee) << "}";
    o << "],\"note_list\":[";  // M2
    for (std::size_t i = 0; i < b.notes.size(); ++i) {
        const NoteTx& n = b.notes[i];
        Amount money;
        for (const auto& m : n.money) money = *money.add(m.amount);
        o << (i ? "," : "") << "{\"kind\":" << js(std::string(noteKindText(n.kind))) << ",\"note\":"
          << js(n.kind == NoteKind::Issue ? noteId(n) : n.note) << ",\"signer\":" << js(n.signer) << ",\"holder\":" << js(n.holder)
          << ",\"recourse\":" << (n.recourse ? "true" : "false") << ",\"money\":" << js(money) << ",\"payments\":[";
        for (std::size_t j = 0; j < n.schedule.size(); ++j)
            o << (j ? "," : "") << "{\"height\":" << n.schedule[j].height << ",\"amount\":" << js(n.schedule[j].amount) << "}";
        o << "]}";
    }
    o << "],\"bank_list\":[";  // M3
    for (std::size_t i = 0; i < b.banks.size(); ++i) {
        const BankTx& t = b.banks[i];
        Amount money;
        for (const auto& m : t.money) money = *money.add(m.amount);
        for (const auto& f : t.founders) money = *money.add(f.share);  // declared capital
        if (t.kind == BankKind::FxTrade && t.money.empty()) money = t.amount;  // a bank paying by amount (step 3)
        o << (i ? "," : "") << "{\"kind\":" << js(std::string(bankKindText(t.kind))) << ",\"bank\":"
          << js(t.kind == BankKind::Found ? bankId(t) : t.bank) << ",\"signer\":" << js(t.signer) << ",\"money\":" << js(money);
        if (t.kind == BankKind::Redeem) o << ",\"redemption\":" << js(redemptionId(t)) << ",\"amount\":" << js(t.amount) << ",\"payee\":" << js(t.payee);
        if (t.kind == BankKind::Settle) o << ",\"redemption\":" << js(t.redemption);
        o << "}";
    }
    o << "]";
    o << ",\"refused\":[";  // bank drill fix 1: (list, position) of what was included as refused
    for (std::size_t i = 0; i < b.refused.size(); ++i)
        o << (i ? "," : "") << "{\"list\":" << js(std::string(refusedSectionText(b.refused[i].section))) << ",\"position\":" << b.refused[i].position << "}";
    o << "]";
    // The ring batch applied before the block (its reveals and ring works): its size and hash here;
    // its items are certificate data, not listed.
    if (a.ring_batch) o << ",\"ring_batch\":{\"bytes\":" << a.ring_batch->size() << ",\"sha3\":" << js(sha3(*a.ring_batch)) << "}";
    o << "}";
    return o.str();
}

bool decodeBlock(const query::BlockAnswer& a, Block& b) {
    std::string error;
    if (!a.full || !decode(a.block, b, Limits{}, error)) {
        std::cerr << "explorer: the block does not decode: " << error << "\n";
        return false;
    }
    return true;
}

// M2: one open note, with its schedule and what is due.
int note() {
    if (args.empty()) return usage();
    Bytes raw;
    query::NotesRequest q;
    if (!unhex(args[0], raw) || raw.size() != 32) return usage();
    std::copy(raw.begin(), raw.end(), q.note.begin());
    int rc = 0;
    const auto a = askFor<query::NotesAnswer>(q, rc);
    if (!a) return rc;
    const auto& [id, n, account_lien] = a->notes.at(0);
    const auto total = noteTotal(n.schedule);
    const auto next = noteNextPayment(n);
    const Amount overdue = noteOverdueAmount(n, a->height);
    if (json()) {
        std::cout << "{\"id\":" << js(id) << ",\"height\":" << a->height << ",\"issuer\":" << js(n.issuer) << ",\"holder\":" << js(n.holder)
                  << ",\"issued\":" << n.issued << ",\"total\":" << js(total ? *total : Amount{}) << ",\"paid\":" << js(n.paid)
                  << ",\"overdue\":" << js(overdue) << ",\"account_lien\":" << (account_lien ? "true" : "false") << ",\"payments\":[";
        for (std::size_t j = 0; j < n.schedule.size(); ++j)
            std::cout << (j ? "," : "") << "{\"height\":" << n.schedule[j].height << ",\"amount\":" << js(n.schedule[j].amount) << "}";
        std::cout << "],\"recourse\":[";
        for (std::size_t j = 0; j < n.recourse.size(); ++j) std::cout << (j ? "," : "") << js(n.recourse[j]);
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "note       " << hex(id) << "\nissuer     " << n.issuer << "\nholder     " << n.holder << "\nissued     height " << n.issued
              << "\ntotal      " << primeText(total ? *total : Amount{}) << " P\npaid       " << primeText(n.paid) << " P\n";
    if (next) std::cout << "next       " << primeText(next->amount) << " P at height " << next->height << "\n";
    std::cout << "status     " << (overdue != Amount{} ? "OVERDUE " + primeText(overdue) + " P" : std::string("in order")) << " at height "
              << a->height << "\n";
    if (account_lien)
        std::cout << "lien       account lien" << (overdue != Amount{} && n.holder != n.issuer ? ": the issuer's address is ARRESTED" : "") << "\n";
    for (const auto& p : n.schedule) std::cout << "  pays " << primeText(p.amount) << " P at height " << p.height << "\n";
    for (const auto& r : n.recourse) std::cout << "  endorser with recourse " << r << "\n";
    return 0;
}

int bank() {
    if (args.empty()) return usage();
    Bytes raw;
    query::BanksRequest q;
    if (!unhex(args[0], raw) || raw.size() != 32) return usage();
    std::copy(raw.begin(), raw.end(), q.bank.begin());
    int rc = 0;
    const auto a = askFor<query::BanksAnswer>(q, rc);
    if (!a) return rc;
    const auto& b = a->banks.at(0);
    Amount capital;
    for (const auto& [o, x] : b.owners) capital = *capital.add(x);
    const std::string state = b.frozen ? "frozen" : b.active ? "active" : "waiting";
    if (json()) {
        std::cout << "{\"id\":" << js(b.id) << ",\"height\":" << a->height << ",\"name\":" << js(b.name) << ",\"registered\":" << b.registered
                  << ",\"state\":" << js(state) << ",\"frozen_at\":" << b.frozen_at << ",\"capital\":" << js(capital)
                  << ",\"deposits\":" << js(b.deposits) << ",\"customers\":" << b.customers << ",\"reserve_account\":" << js(b.reserve)
                  << ",\"owners\":[";
        for (std::size_t i = 0; i < b.owners.size(); ++i)
            std::cout << (i ? "," : "") << "{\"address\":" << js(b.owners[i].first) << ",\"shares\":" << js(b.owners[i].second) << "}";
        std::cout << "],\"roles\":[";
        for (std::size_t i = 0; i < b.roles.size(); ++i)
            std::cout << (i ? "," : "") << "{\"role\":" << js(std::string(b.roles[i].role == BankRole::Deposit ? "deposit" : "operations"))
                      << ",\"address\":" << js(b.roles[i].address) << "}";
        std::cout << "],\"redemptions\":[";
        for (std::size_t i = 0; i < a->redemptions.size(); ++i) {
            const auto& [id, r] = a->redemptions[i];
            std::cout << (i ? "," : "") << "{\"id\":" << js(id) << ",\"payee\":" << js(r.payee) << ",\"amount\":" << js(r.amount)
                      << ",\"due\":" << r.due << "}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "bank       " << hex(b.id) << (b.name.empty() ? "" : "\nname       " + b.name) << "\nregistered height " << b.registered
              << "\nstate      " << (b.frozen ? "FROZEN since height " + std::to_string(b.frozen_at) : state) << " at height " << a->height
              << "\ncapital    " << primeText(capital) << " P\ndeposits   " << primeText(b.deposits) << " P from " << b.customers
              << " customer(s)\nreserve    " << b.reserve << "\n";
    for (const auto& [o, x] : b.owners) std::cout << "  owner " << o << ": " << primeText(x) << " P of shares\n";
    for (const auto& r : b.roles) std::cout << "  " << (r.role == BankRole::Deposit ? "deposit to " : "operations ") << r.address << "\n";
    for (const auto& [id, r] : a->redemptions)
        std::cout << "  redemption " << hex(id).substr(0, 16) << ": " << primeText(r.amount) << " P to " << r.payee << ", due by height " << r.due
                  << (r.due <= a->height ? " (OVERDUE)" : "") << "\n";
    return 0;
}

int block() {
    if (args.empty()) return usage();
    auto r = blockRequest(args[0]);
    if (!r) return usage();
    r->full = flag("full") || json();
    int rc = 0;
    const auto a = askFor<query::BlockAnswer>(*r, rc);
    if (!a) return rc;
    const auto& s = a->summary;
    Block b;
    if (r->full && !decodeBlock(*a, b)) return 2;
    if (json()) {
        std::cout << blockJson(*a, b) << "\n";
        return 0;
    }
    std::cout << "height     " << s.height << "\nhash       " << hex(s.hash) << "\ntime       " << isoTime(s.local_time)
              << " (local, approximate)\nprime      " << s.prime.get_str() << "\nprovider   " << (s.provider.empty() ? "(genesis)" : s.provider)
              << "\nranges     " << s.ranges;
    if (s.has_span) std::cout << " covering [" << s.span_start.get_str() << ", " << s.span_end.get_str() << "]";
    std::cout << "\ntransfers  " << s.transfers << "\ngovernance " << s.governance << "\nrings      " << s.ring_commits << " commits, "
              << s.ring_payees << " payees, " << s.ring_reveals << " reveals\n";
    if (!r->full) return 0;
    if (b.prime) std::cout << "witness    " << b.prime->witness.get_str() << "\n";
    for (const auto& x : b.ranges)
        std::cout << "  range    [" << x.accepted_start.get_str() << ", " << x.end.get_str() << "] by " << x.provider << "\n";
    for (const auto& t : b.transfers) {
        Amount total;
        for (const auto& o : t.outputs) total = *total.add(o.amount);
        std::cout << "  transfer " << hex(sha3(encode(t))) << " from " << t.sender << " nonce " << t.nonce << ": " << t.outputs.size()
                  << " outputs, " << primeText(total) << " P, fee " << t.fee.str() << "u"
                  << (t.memo.empty() ? "" : ", memo \"" + memoText(t.memo) + "\"") << "\n";
        for (const auto& o : t.outputs)
            std::cout << "      -> " << o.receiver << "  " << primeText(o.amount) << " p" << o.asset.get_str() << "\n";
    }
    for (const auto& v : b.governance)
        std::cout << "  " << (v.kind == GovernanceTxKind::Vote ? "vote" : "ready") << "     on proposal "
                  << hex(proposalId(v.proposal)).substr(0, 16) << "\n";
    for (const auto& c : b.ring_commits) std::cout << "  ring commit by " << c.discoverer << "\n";
    for (const auto& x : b.ring_payees) std::cout << "  ring payee ring " << x.ring << " -> " << x.payee << "\n";
    for (const auto& n : b.notes) {  // M2
        Amount money, total;
        for (const auto& m : n.money) money = *money.add(m.amount);
        for (const auto& p : n.schedule) total = *total.add(p.amount);
        std::cout << "  note " << noteKindText(n.kind) << " " << hex(n.kind == NoteKind::Issue ? noteId(n) : n.note).substr(0, 16) << " by "
                  << n.signer;
        if (n.kind == NoteKind::Issue) std::cout << ": " << primeText(total) << " P in " << n.schedule.size() << " payment(s) to " << n.holder;
        if (n.kind == NoteKind::Endorse) std::cout << " to " << n.holder << (n.recourse ? " (with recourse)" : "");
        if (money != Amount{}) std::cout << (n.kind == NoteKind::Pay ? ", paid " : ", price ") << primeText(money) << " P";
        std::cout << "\n";
    }
    for (const auto& t : b.banks) {  // M3
        Amount money;
        for (const auto& m : t.money) money = *money.add(m.amount);
        std::cout << "  bank " << bankKindText(t.kind) << " " << hex(t.kind == BankKind::Found ? bankId(t) : t.bank).substr(0, 16) << " by "
                  << t.signer;
        if (t.kind == BankKind::Found) {
            for (const auto& f : t.founders) money = *money.add(f.share);
            std::cout << ": capital " << primeText(money) << " P from " << t.founders.size() << " founder(s)";
        }
        if (t.kind == BankKind::Redeem) std::cout << ": redeem " << primeText(t.amount) << " P to " << t.payee;
        if (t.kind == BankKind::Settle) std::cout << ": pays redemption " << hex(t.redemption).substr(0, 16) << " from the operations addresses";
        if (t.kind == BankKind::Reserve) std::cout << ": " << primeText(money) << " P to the reserve";
        if (t.kind == BankKind::Release) std::cout << ": " << primeText(money) << " P out of the reserve";
        if (t.kind == BankKind::Rate) std::cout << ": deposit rate " << t.rate << " basis points a year";
        if (t.kind == BankKind::Service) std::cout << (t.name.empty() ? std::string(": service withdrawn") : ": service at " + t.name);
        if (t.kind == BankKind::Borrow) std::cout << ": borrow " << primeText(t.amount) << " P from the Fed against " << t.notes.size() << " note(s)";
        if (t.kind == BankKind::Repay) std::cout << ": repays Fed loan " << hex(t.loan).substr(0, 16) << " from the operations addresses";
        if (t.kind == BankKind::FxTrade) {  // the public price history: real trades, with the price they imply
            u128 scale = 1;
            for (std::uint64_t i = 0; i < fxDecimals(t.currency); ++i) scale *= 10;
            const Amount per_coin = t.other_amount == Amount(0) ? Amount(0) : Amount::fromRaw(money.raw() * scale / t.other_amount.raw());
            std::cout << ": customer " << (t.side == kFxCustomerBuys ? "buys " : "sells ") << t.other_amount.str() << " smallest units of "
                      << fxCurrencyName(t.currency) << " for " << primeText(money) << " P (" << primeText(per_coin) << " P per coin)"
                      << (t.side == kFxCustomerBuys ? ", locked" : "");
        }
        if (t.kind == BankKind::FxFill) std::cout << (t.other_tx == Hash256{} ? ": refund of FX trade " : ": filled FX trade ") << hex(t.trade);
        if (t.kind == BankKind::FxDispute) std::cout << ": FX dispute" << (t.trade == Hash256{} ? "" : " of trade " + hex(t.trade));
        std::cout << "\n";
    }
    for (const auto& k : b.new_keys) std::cout << "  new key  " << k.address << "\n";
    for (const auto& x : b.refused)  // bank drill fix 1
        std::cout << "  refused  " << refusedSectionText(x.section) << " " << x.position
                  << " (paid its fee and used its nonce, nothing else; the wallet's tx shows why)\n";
    if (a->ring_batch) std::cout << "  ring batch " << a->ring_batch->size() << " bytes, applied before this block\n";
    return 0;
}

// ---------------------------------------------------------------- numbers

int factor() {
    Integer n;
    if (args.empty() || !integerArg(args[0], n)) return usage();
    int rc = 0;
    const auto a = askFor<query::FactorAnswer>(query::FactorRequest{n}, rc);
    if (!a) return rc;
    if (json()) {
        std::cout << "{\"n\":" << js(a->n) << ",\"prime\":" << (a->prime ? "true" : "false") << ",\"factors\":[";
        for (std::size_t i = 0; i < a->factors.size(); ++i)
            std::cout << (i ? "," : "") << "[" << js(a->factors[i].first) << "," << a->factors[i].second << "]";
        std::cout << "],\"steps\":[";
        for (std::size_t i = 0; i < a->steps.size(); ++i)
            std::cout << (i ? "," : "") << "{\"m\":" << js(a->steps[i].m) << ",\"d\":" << js(a->steps[i].d) << ",\"height\":" << a->steps[i].height << "}";
        std::cout << "]}\n";
        return 0;
    }
    if (a->prime) {
        std::cout << a->n.get_str() << " is a prime of the chain\n";
        return 0;
    }
    std::cout << a->n.get_str() << " = " << factorText(a->factors) << "\n";
    for (const auto& s : a->steps)
        std::cout << "  " << s.m.get_str() << " → divisor " << s.d.get_str() << " (h " << s.height << ")\n";
    return 0;
}

int pratt() {
    Integer p;
    if (args.empty() || !integerArg(args[0], p)) return usage();
    int rc = 0;
    const auto a = askFor<query::PrattAnswer>(query::PrattRequest{p}, rc);
    if (!a) return rc;
    std::string why;
    if (!query::verifyPratt(*a, why)) {
        std::cerr << "explorer: the follower's certificate of " << p.get_str() << " does NOT check: " << why << "\n";
        return 1;
    }
    std::map<Integer, const query::PrattNode*> by;
    for (const auto& n : a->nodes) by[n.p] = &n;
    if (json()) {
        std::cout << "{\"p\":" << js(a->p) << ",\"checked\":true,\"nodes\":[";
        for (std::size_t i = 0; i < a->nodes.size(); ++i) {
            const auto& n = a->nodes[i];
            std::cout << (i ? "," : "") << "{\"p\":" << js(n.p) << ",\"witness\":" << js(n.witness) << ",\"height\":" << n.height
                      << ",\"factors\":[";
            for (std::size_t j = 0; j < n.factors.size(); ++j)
                std::cout << (j ? "," : "") << "[" << js(n.factors[j].first) << "," << n.factors[j].second << "]";
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::set<Integer> shown, seeds;
    std::function<void(const Integer&, int)> show = [&](const Integer& q, int depth) {
        const auto* n = by.at(q);
        const std::string pad(static_cast<std::size_t>(depth) * 2, ' ');
        if (n->factors.empty()) { seeds.insert(q); return; }
        if (shown.count(q)) {
            std::cout << pad << q.get_str() << " is prime (shown above)\n";
            return;
        }
        shown.insert(q);
        std::cout << pad << q.get_str() << " is prime (h " << n->height << "): witness " << n->witness.get_str() << ", "
                  << Integer(q - 1).get_str() << " = " << factorText(n->factors) << "\n";
        std::string qs;
        for (const auto& [f, e] : n->factors) qs += (qs.empty() ? "" : ", ") + f.get_str();
        std::cout << pad << "  " << n->witness.get_str() << "^" << Integer(q - 1).get_str() << " ≡ 1 and " << n->witness.get_str() << "^("
                  << Integer(q - 1).get_str() << "/q) ≢ 1 (mod " << q.get_str() << ") for q in {" << qs << "}\n";
        for (const auto& [f, e] : n->factors) show(f, depth + 1);
    };
    show(a->p, 0);
    if (!seeds.empty()) {
        std::string s;
        for (const auto& q : seeds) s += (s.empty() ? "" : ", ") + q.get_str();
        std::cout << "  (" << s << ": genesis seeds, prime by definition)\n";
    }
    std::cout << "certificate checked: " << a->nodes.size() << " primes\n";
    return 0;
}

int prime() {
    Integer p;
    if (args.empty() || !integerArg(args[0], p)) return usage();
    int rc = 0;
    const auto a = askFor<query::PrattAnswer>(query::PrattRequest{p}, rc);
    if (!a) return rc;
    if (a->nodes.empty() || a->nodes.back().p != p) { std::cerr << "explorer: " << p.get_str() << " is not a prime of the chain\n"; return 1; }
    if (std::string why; !query::verifyPratt(*a, why)) {
        std::cerr << "explorer: the follower's certificate of " << p.get_str() << " does NOT check: " << why << "\n";
        return 1;
    }
    const auto& node = a->nodes.back();
    query::BlockRequest r;
    r.height = node.height;
    const auto b = askFor<query::BlockAnswer>(r, rc);
    if (!b) return rc;
    if (json()) {
        std::cout << "{\"prime\":" << js(p) << ",\"height\":" << node.height << ",\"block\":" << js(b->summary.hash) << ",\"provider\":"
                  << js(b->summary.provider) << ",\"witness\":" << js(node.witness) << ",\"local_time\":" << b->summary.local_time << "}\n";
        return 0;
    }
    std::cout << "prime      " << p.get_str() << "\nblock      h " << node.height << " " << hex(b->summary.hash) << "\nprovider   "
              << (b->summary.provider.empty() ? "(genesis)" : b->summary.provider) << "\nwitness    " << node.witness.get_str() << ", "
              << Integer(p - 1).get_str() << " = " << factorText(node.factors) << "\ntime       " << isoTime(b->summary.local_time)
              << " (local, approximate)\n"
              << "holders    not indexed yet (the index keeps history by address; see `address A`)\n";
    return 0;
}

// ---------------------------------------------------------------- addresses and money

int address() {
    if (args.empty() || !isUserAddress(args[0])) return usage();
    query::HistoryRequest r;
    r.address = args[0];
    r.page = query::kMaxPage;
    std::map<std::string, Amount> balance;  // asset text -> the newest running balance
    std::map<query::EventKind, Amount> totals;
    std::map<query::EventKind, std::uint64_t> counts;
    std::uint64_t first = 0, last = 0, events = 0;
    int rc = 0;
    for (int page = 0; page < 1000; ++page) {
        const auto h = askFor<query::HistoryAnswer>(r, rc);
        if (!h) return rc;
        for (const auto& e : h->entries) {
            const std::string asset = query::assetText(e.event.asset);
            if (!balance.count(asset)) balance[asset] = e.balance;
            if (!last) last = e.event.height;
            first = e.event.height;
            totals[e.event.kind] = *totals[e.event.kind].add(e.event.amount);
            ++counts[e.event.kind];
            ++events;
        }
        if (!h->more) break;
        r.before = h->next_before;
        if (page == 999) std::cerr << "explorer: stopped after 1,000,000 events; balances are right, first activity and totals cover only those\n";
    }
    Amount held;
    std::size_t assets = 0;
    for (const auto& [asset, amount] : balance)
        if (amount != Amount(0)) { held = *held.add(amount); ++assets; }
    if (json()) {
        std::cout << "{\"address\":" << js(args[0]) << ",\"events\":" << events << ",\"first_height\":" << first << ",\"last_height\":" << last
                  << ",\"total\":" << js(held) << ",\"holdings\":{";
        bool comma = false;
        for (const auto& [asset, amount] : balance)
            if (amount != Amount(0)) { std::cout << (comma ? "," : "") << js(asset) << ":" << js(amount); comma = true; }
        std::cout << "},\"by_kind\":{";
        comma = false;
        for (const auto& [k, amount] : totals) {
            std::cout << (comma ? "," : "") << js(query::eventKindName(k)) << ":{\"total\":" << js(amount) << ",\"count\":" << counts[k] << "}";
            comma = true;
        }
        std::cout << "}}\n";
        return 0;
    }
    if (!events) {
        std::cout << args[0] << ": no activity on the chain\n";
        return 0;
    }
    std::cout << "address    " << args[0] << "\nholds      " << primeText(held) << " P in " << assets << " prime(s)\n";
    for (const auto& [asset, amount] : balance)
        if (amount != Amount(0)) std::cout << "             " << asset << "  " << primeText(amount) << "\n";
    std::cout << "activity   first h " << first << ", last h " << last << ", " << events << " events\n";
    for (const auto& [k, amount] : totals)
        std::cout << "  " << query::eventKindName(k) << std::string(14 - std::min<std::size_t>(13, std::string(query::eventKindName(k)).size()), ' ')
                  << primeText(amount) << " P  (" << counts[k] << ")\n";
    return 0;
}

int validators() {
    int rc = 0;
    const auto a = askFor<query::ValidatorsAnswer>(query::ValidatorsRequest{}, rc);
    if (!a) return rc;
    if (json()) {
        std::cout << "{\"epoch\":" << a->epoch << ",\"epoch_length\":" << a->epoch_length << ",\"set_digest\":" << js(a->set_digest)
                  << ",\"validators\":[";
        for (std::size_t i = 0; i < a->validators.size(); ++i)
            std::cout << (i ? "," : "") << "{\"key_id\":" << js(a->validators[i].key_id) << ",\"payout\":" << js(a->validators[i].payout) << "}";
        std::cout << "],\"proposals\":[";
        for (std::size_t i = 0; i < a->proposals.size(); ++i) {
            const auto& p = a->proposals[i];
            std::cout << (i ? "," : "") << "{\"id\":" << js(p.id) << ",\"kind\":" << int(p.kind) << ",\"effective_height\":" << p.effective_height
                      << ",\"expiry_height\":" << p.expiry_height << ",\"votes\":" << p.votes << ",\"quorum\":" << p.quorum
                      << ",\"scheduled\":" << (p.scheduled ? "true" : "false") << "}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "epoch " << a->epoch << " (every " << a->epoch_length << " blocks), set " << hex(a->set_digest).substr(0, 16) << "\n";
    for (const auto& v : a->validators) std::cout << "  " << v.key_id << "  payout " << v.payout << "\n";
    if (a->proposals.empty()) std::cout << "no open proposals\n";
    for (const auto& p : a->proposals)
        std::cout << "  proposal " << hex(p.id).substr(0, 16) << " kind " << int(p.kind) << ": " << p.votes << "/" << p.quorum << " votes, "
                  << (p.scheduled ? "scheduled for h " + std::to_string(p.effective_height)
                                  : "open until h " + std::to_string(p.expiry_height))
                  << "\n";
    return 0;
}

int pool() {
    int rc = 0;
    const auto a = askFor<query::PoolAnswer>(query::PoolRequest{}, rc);
    if (!a) return rc;
    Amount total, paid;
    for (const auto& e : a->pool) total = *total.add(e.amount);
    for (const auto& e : a->last_payouts) paid = *paid.add(e.amount);
    if (json()) {
        std::cout << "{\"total\":" << js(total) << ",\"pool\":{";
        for (std::size_t i = 0; i < a->pool.size(); ++i)
            std::cout << (i ? "," : "") << js(query::assetText(a->pool[i].asset)) << ":" << js(a->pool[i].amount);
        std::cout << "},\"epoch_length\":" << a->epoch_length << ",\"last_distribution\":" << a->last_distribution
                  << ",\"last_paid\":" << js(paid) << ",\"last_payouts\":" << a->last_payouts.size()
                  << ",\"next_distribution\":" << a->next_distribution << "}\n";
        return 0;
    }
    std::cout << "fee pool   " << primeText(total) << " P in " << a->pool.size() << " asset(s)\n";
    for (const auto& e : a->pool) std::cout << "             " << query::assetText(e.asset) << "  " << primeText(e.amount) << "\n";
    std::cout << "last       " << (a->last_distribution ? "h " + std::to_string(a->last_distribution) + ": " + primeText(paid) + " P to " +
                                                              std::to_string(a->last_payouts.size()) + " payout(s)"
                                                        : std::string("none yet"))
              << "\nnext       h " << a->next_distribution << " (every " << a->epoch_length << " blocks)\n";
    return 0;
}

int miners() {
    std::uint64_t n = 1000;
    if (!opt("blocks").empty() && !wholeNumber(opt("blocks"), n)) return usage();
    const std::uint64_t since = parseDate(opt("since"));
    if (!opt("since").empty() && !since) { std::cerr << "explorer: --since takes YYYY-MM-DD\n"; return 64; }
    if (n > query::kMaxPage) {
        std::cerr << "explorer: miners looks at most " << query::kMaxPage << " blocks\n";
        n = query::kMaxPage;
    }
    int rc = 0;
    const auto latest = askFor<query::LatestAnswer>(query::LatestRequest{n}, rc);
    if (!latest) return rc;
    struct Row {
        std::uint64_t primes{0}, ranges{0};
        Integer integers{0};
    };
    std::map<Address, Row> rows;
    std::uint64_t blocks = 0, low = 0, high = 0;
    for (const auto& s : latest->blocks) {
        if (since && s.local_time && s.local_time < since) break;
        ++blocks;
        if (!high) high = s.height;
        low = s.height;
        if (!s.provider.empty()) ++rows[s.provider].primes;
        if (!s.ranges) continue;
        query::BlockRequest r;
        r.height = s.height;
        r.full = true;
        const auto a = askFor<query::BlockAnswer>(r, rc);
        if (!a) return rc;
        Block b;
        if (!decodeBlock(*a, b)) return 2;
        for (const auto& x : b.ranges) {
            auto& row = rows[x.provider];
            ++row.ranges;
            row.integers += x.end - x.accepted_start + 1;
        }
    }
    std::vector<std::pair<Address, Row>> sorted(rows.begin(), rows.end());
    std::stable_sort(sorted.begin(), sorted.end(), [](const auto& x, const auto& y) {
        return x.second.integers != y.second.integers ? x.second.integers > y.second.integers : x.second.primes > y.second.primes;
    });
    if (sorted.size() > 20) sorted.resize(20);
    if (!json()) {
        std::cout << blocks << " blocks (h " << low << " to " << high << "), top " << sorted.size() << " providers:\n";
        if (since && blocks == latest->blocks.size() && blocks == query::kMaxPage)
            std::cout << "(only the last " << query::kMaxPage << " blocks: --since reaches further back)\n";
    }
    for (const auto& [who, row] : sorted) {
        query::RewardsRequest rr;
        rr.address = who;
        rr.from_local_time = since;
        const auto ra = askFor<query::RewardsAnswer>(rr, rc);
        if (!ra) return rc;
        Amount rewards;
        for (const auto& l : ra->totals) rewards = *rewards.add(l.total);
        if (json()) {
            std::cout << "{\"provider\":" << js(who) << ",\"ranges\":" << row.ranges << ",\"integers\":" << js(row.integers)
                      << ",\"primes\":" << row.primes << ",\"rewards\":" << js(rewards) << "}\n";
            continue;
        }
        std::cout << "  " << who << "  " << row.ranges << " ranges (" << row.integers.get_str() << " integers), " << row.primes
                  << " primes, rewards " << primeText(rewards) << " P" << (since ? " since " + opt("since") : " (all time)") << "\n";
    }
    return 0;
}

// T1b: checks observers' checkpoint files against each other and against the asker's own follower.
int checkpoints() {
    if (args.empty()) return usage();
    struct Seen {
        Hash256 hash{}, root{};
        std::set<Address> observers;
    };
    std::map<std::uint64_t, std::vector<Seen>> at;  // height -> the distinct (hash, root) pairs signed for it
    struct Tally {
        std::uint64_t lines{0}, good{0}, bad_signature{0}, other_network{0}, unreadable{0}, first{0}, last{0};
    };
    std::map<Address, Tally> by;
    std::uint64_t unreadable = 0;
    for (const auto& file : args) {
        std::ifstream in(file);
        if (!in) { std::cerr << "explorer: cannot read " << file << "\n"; return 2; }
        std::string line;
        std::size_t n = 0;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            if (++n > 1000000) {
                std::cerr << "explorer: " << file << ": stopped after 1,000,000 lines (not checked in full: NOT CLEAN)\n";
                ++unreadable;
                break;
            }
            Checkpoint c;
            std::string why;
            if (line.size() > 65536 || !parseCheckpointLine(line, c, why)) { ++unreadable; continue; }
            auto& t = by[checkpointObserver(c)];
            ++t.lines;
            if (c.network_id != opt("network")) { ++t.other_network; continue; }
            if (!verifyCheckpoint(c)) { ++t.bad_signature; continue; }
            ++t.good;
            if (!t.first || c.height < t.first) t.first = c.height;
            t.last = std::max(t.last, c.height);
            auto& v = at[c.height];
            auto it = std::find_if(v.begin(), v.end(), [&](const Seen& x) { return x.hash == c.block_hash && x.root == c.state_root; });
            if (it == v.end()) v.push_back(Seen{c.block_hash, c.state_root, {}}), it = v.end() - 1;
            it->observers.insert(checkpointObserver(c));
        }
    }
    // Each signed height against the asker's own follower.
    std::uint64_t mine_ok = 0, mine_differ = 0, beyond = 0, conflicts = 0, agreed = 0;
    std::vector<std::string> problems;
    bool broken = false;  // the last agreed height is the last one before the first problem
    for (const auto& [h, v] : at) {
        if (v.size() > 1) {
            broken = true;
            ++conflicts;
            problems.push_back("h " + std::to_string(h) + ": observers signed " + std::to_string(v.size()) + " different blocks");
        }
        query::BlockRequest r;
        r.height = h;
        r.full = true;
        std::string error;
        bool refused = false;
        const auto a = ask(opt("query"), opt("network"), r, error, refused);
        const auto* ba = a ? std::get_if<query::BlockAnswer>(&*a) : nullptr;
        if (!ba) {
            if (!refused) { std::cerr << "explorer: " << error << "\n"; return 2; }
            ++beyond;  // not in the asker's index yet
            continue;
        }
        Block b;
        if (!decodeBlock(*ba, b)) return 2;
        const Hash256 hash = blockHash(b.header);
        bool all = v.size() == 1;
        for (const auto& x : v) {
            if (x.hash == hash && x.root == b.header.state_root) { ++mine_ok; continue; }
            ++mine_differ;
            all = false;
            std::string who;
            for (const auto& o : x.observers) who += (who.empty() ? "" : ", ") + o;
            problems.push_back("h " + std::to_string(h) + ": " + who + " signed block " + hex(x.hash).substr(0, 16) + ", your follower has " +
                               hex(hash).substr(0, 16));
        }
        if (!all) broken = true;
        if (!broken) agreed = h;
    }
    const bool clean = !unreadable && !conflicts && !mine_differ &&
                       std::all_of(by.begin(), by.end(), [](const auto& e) { return !e.second.bad_signature && !e.second.other_network; });
    if (json()) {
        for (const auto& [who, t] : by)
            std::cout << "{\"observer\":" << js(who) << ",\"lines\":" << t.lines << ",\"verified\":" << t.good
                      << ",\"bad_signature\":" << t.bad_signature << ",\"other_network\":" << t.other_network << ",\"first\":" << t.first
                      << ",\"last\":" << t.last << "}\n";
        std::cout << "{\"heights\":" << at.size() << ",\"match_your_chain\":" << mine_ok << ",\"differ_from_your_chain\":" << mine_differ
                  << ",\"conflicts\":" << conflicts << ",\"beyond_your_follower\":" << beyond << ",\"unreadable_lines\":" << unreadable
                  << ",\"last_agreed_height\":" << agreed << ",\"clean\":" << (clean ? "true" : "false") << "}\n";
        return clean ? 0 : 1;
    }
    for (const auto& [who, t] : by)
        std::cout << "observer " << who << ": " << t.good << " verified (h " << t.first << " to " << t.last << ")"
                  << (t.bad_signature ? ", " + std::to_string(t.bad_signature) +
                                            " lines whose signature does NOT verify (forged, or not this observer's)"
                                      : "")
                  << (t.other_network ? ", " + std::to_string(t.other_network) + " for another network" : "") << "\n";
    if (unreadable) std::cout << unreadable << " unreadable line(s)\n";
    std::cout << at.size() << " heights signed: " << mine_ok << " match your follower's chain, " << mine_differ << " differ, "
              << conflicts << " conflict(s) between observers, " << beyond << " beyond your follower\n";
    for (std::size_t i = 0; i < problems.size() && i < 20; ++i) std::cout << "  " << problems[i] << "\n";
    if (problems.size() > 20) std::cout << "  ... " << problems.size() - 20 << " more\n";
    std::cout << "last height before any disagreement (with your follower): " << agreed << "\n" << (clean ? "clean\n" : "NOT CLEAN\n");
    return clean ? 0 : 1;
}

int exportBlocks() {
    std::uint64_t from = 0, to = 0;
    if (!wholeNumber(opt("from"), from) || !wholeNumber(opt("to"), to) || to < from) return usage();
    if (to - from >= 100000) { std::cerr << "explorer: at most 100,000 blocks per export\n"; return 64; }
    for (std::uint64_t h = from; h <= to; ++h) {
        query::BlockRequest r;
        r.height = h;
        r.full = true;
        int rc = 0;
        const auto a = askFor<query::BlockAnswer>(r, rc);
        if (!a) return rc;
        Block b;
        if (!decodeBlock(*a, b)) return 2;
        std::cout << blockJson(*a, b) << "\n";
    }
    return 0;
}

}  // namespace


int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const std::string command = argv[1];
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--", 0) != 0) {
            args.push_back(a);
            continue;
        }
        const std::string name = a.substr(2);
        if (name == "json" || name == "full") {
            g[name] = "1";
            continue;
        }
        if (i + 1 >= argc) return usage();
        g[name] = argv[++i];
    }
    {
        std::string error;
        for (const auto& [k, v] : walletConf(error))
            if (!g.count(k)) g[k] = v;
        if (!error.empty()) std::cerr << "warning: " << error << "\n";
    }
    if (opt("query").empty() || opt("network").empty()) {
        std::cerr << "explorer: needs --query PATH (a follower's query.sock, index = true) and --network ID\n";
        return 64;
    }
    try {
        if (command == "status") return status();
        if (command == "latest") return latest();
        if (command == "block") return block();
        if (command == "note") return note();
        if (command == "bank") return bank();
        if (command == "prime") return prime();
        if (command == "factor") return factor();
        if (command == "pratt") return pratt();
        if (command == "address") return address();
        if (command == "validators") return validators();
        if (command == "pool") return pool();
        if (command == "miners") return miners();
        if (command == "export") return exportBlocks();
        if (command == "checkpoint") return checkpoints();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
