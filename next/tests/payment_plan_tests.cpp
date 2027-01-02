// Does the moved planner plan what the wallet's own planner planned? (docs/phone-app.md, the planner
// extraction of 2027-01-01.) The question is not whether the new one is reasonable. It is whether it
// is the same, because the old one has been choosing which primes to spend on a live chain for weeks
// and any difference is a change in behaviour nobody asked for.
//
// So below is a frozen copy of the original, taken verbatim from wallet.cpp at f476c9e, with only
// the two renames applied. Both are run on the same random accounts and every field of every
// transfer is compared. The copy earns its keep as an oracle; it is not built into anything else.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "primechain_next/assets.hpp"
#include "primechain_next/payment_plan.hpp"

using namespace primechain::next;

namespace reference {


// Plans transfers that pay `lines` from main-chain holdings, fewest assets first (largest holdings
// first), a line never split between transfers, at most `max_outputs` outputs and `max_inputs` assets per
// transfer. Transfer i gets nonces[i]. Empty with `error` if funds are short.
// The fee is `rate` for each piece: each output, one prime to one receiver, and `extra` more (a note or a bank
// transaction: 2). It comes from one holding (the engine takes it in one asset), so how many outputs there are
// and what is left to pay with depend on each other: a transfer is planned again until its fee covers it.
std::vector<PlannedTransfer> plan(const std::vector<wire::AccountHolding>& hs, const std::vector<PaymentLine>& lines, const Amount& rate,
                          std::size_t max_outputs, std::size_t max_inputs, const std::vector<std::uint64_t>& nonces, const Address& me,
                          const std::string& asset_only, const std::string& network_id, std::string& error, std::size_t extra = 0) {
    std::vector<wire::AccountHolding> pool;
    for (const auto& h : hs)
        if (h.ring == 0 && h.amount != Amount(0) && (asset_only.empty() || h.asset.get_str() == asset_only)) pool.push_back(h);
    std::stable_sort(pool.begin(), pool.end(), [](const auto& x, const auto& y) { return y.amount < x.amount; });
    // What transfers already planned took, by place in the pool: only what is touched, as an account may hold
    // 200,000 primes.
    std::map<std::size_t, Amount> spent;
    std::size_t start = 0;  // everything before it is spent
    struct Open {
        std::map<std::size_t, Amount> taken;  // by place in the pool, the fee included
        std::vector<TransferOutput> outputs;
        std::size_t payer{0};                 // the holding that pays the fee
        Amount fee;
        std::vector<const PaymentLine*> lines;
    };
    auto left = [&](const std::map<std::size_t, Amount>& taken, std::size_t i) {
        Amount a = pool[i].amount;
        if (const auto it = spent.find(i); it != spent.end()) a = *a.sub(it->second);
        if (const auto it = taken.find(i); it != taken.end()) a = *a.sub(it->second);
        return a;
    };
    // One transfer that pays these lines, with a fee for at least `pieces`.
    auto build = [&](const std::vector<const PaymentLine*>& paid, std::size_t pieces) -> std::optional<Open> {
        for (;;) {
            Open o;
            o.lines = paid;
            const auto fee = rate.mul(pieces);
            if (!fee) { error = "the fee is too large"; return std::nullopt; }
            o.fee = *fee;
            o.payer = start;  // the largest holding left that covers it
            while (o.payer < pool.size() && (left(o.taken, o.payer) < o.fee || left(o.taken, o.payer) == Amount(0))) ++o.payer;
            if (o.payer >= pool.size()) { error = "no single holding left covers the fee"; return std::nullopt; }
            o.taken[o.payer] = o.fee;
            std::size_t at = start;
            for (const PaymentLine* line : paid) {
                Amount want = line->amount;
                while (want != Amount(0)) {
                    while (at < pool.size() && left(o.taken, at) == Amount(0)) ++at;
                    if (at >= pool.size()) { error = "the holdings do not cover the payments and fees"; return std::nullopt; }
                    const Amount have = left(o.taken, at), t = have < want ? have : want;
                    o.taken[at] = *o.taken[at].add(t);
                    want = *want.sub(t);
                    o.outputs.push_back({pool[at].asset, t, line->to});
                }
            }
            if (o.outputs.size() + extra <= pieces) return o;
            pieces = o.outputs.size() + extra;
        }
    };
    std::vector<PlannedTransfer> out;
    std::optional<Open> cur;
    auto close = [&]() {
        PlannedTransfer p;
        p.t.network_id = network_id;
        p.t.sender = me;
        std::map<Integer, Amount> inputs;  // increasing asset order
        for (const auto& [i, amount] : cur->taken) {
            inputs[pool[i].asset] = amount;
            spent[i] = *spent[i].add(amount);
        }
        while (start < pool.size() && left({}, start) == Amount(0)) ++start;
        for (const auto& [asset, amount] : inputs) p.t.inputs.push_back({asset, amount});
        p.t.outputs = cur->outputs;
        p.t.fee_asset = pool[cur->payer].asset;
        p.t.fee = cur->fee;
        p.t.nonce = nonces.at(out.size());
        for (const PaymentLine* line : cur->lines) p.lines.push_back(line->number);
        out.push_back(std::move(p));
        cur.reset();
    };
    for (const auto& line : lines) {
        for (;;) {
            std::vector<const PaymentLine*> paid = cur ? cur->lines : std::vector<const PaymentLine*>{};
            paid.push_back(&line);
            auto o = build(paid, (cur ? cur->outputs.size() : 0) + 1 + extra);
            if (o && o->outputs.size() <= max_outputs && o->taken.size() <= max_inputs) {
                cur = std::move(o);
                break;
            }
            if (!cur) {  // alone in its transfer
                if (o) error = "one payment needs more than the limits of a transfer";
                return {};
            }
            close();  // does not fit: the line goes in a new transfer
        }
    }
    error.clear();
    if (cur) close();
    return out;
}

}  // namespace reference

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const std::string& what) {
    ++checks;
    if (ok) return;
    ++failures;
    std::printf("  FAIL: %s\n", what.c_str());
}

std::string show(const Transfer& t) {
    std::string s = t.network_id + "|" + t.sender + "|n" + std::to_string(t.nonce) + "|in:";
    for (const auto& i : t.inputs) s += i.asset.get_str() + ":" + i.amount.str() + ",";
    s += "|out:";
    for (const auto& o : t.outputs) s += o.asset.get_str() + ":" + o.amount.str() + ">" + o.receiver + ",";
    s += "|fee:" + t.fee.str() + "@" + t.fee_asset.get_str();
    return s;
}

// Every field that a transfer carries out of the planner. A signature is not set here, so it is not
// compared; everything that decides what is spent is.
bool same(const std::vector<PlannedTransfer>& a, const std::vector<PlannedTransfer>& b, std::string& how) {
    if (a.size() != b.size()) {
        how = "different number of transfers: " + std::to_string(a.size()) + " and " + std::to_string(b.size());
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (show(a[i].t) != show(b[i].t)) {
            how = "transfer " + std::to_string(i) + ":\n    was " + show(a[i].t) + "\n    now " + show(b[i].t);
            return false;
        }
        if (a[i].lines != b[i].lines) {
            how = "transfer " + std::to_string(i) + " pays different lines";
            return false;
        }
    }
    return true;
}

std::string addressOf(unsigned n) {
    std::string s = "pchy3_";
    for (int i = 0; i < 40; ++i) s += "0123456789abcdef"[(n >> (i % 8 * 4)) % 16];
    return s;
}

}  // namespace

int main() {
    std::printf("payment plan tests\n");
    std::mt19937_64 rng(20270101);

    // The sums a planned transfer must satisfy, whoever planned it: what goes in equals what comes
    // out plus the fee, the fee is in one asset, and inputs are in increasing asset order with one
    // entry each.
    auto sound = [&](const std::vector<PlannedTransfer>& plan, const std::string& what) {
        for (const auto& p : plan) {
            std::map<Integer, Amount> in, out;
            for (const auto& i : p.t.inputs) {
                check(in.find(i.asset) == in.end(), what + ": one input per asset");
                in[i.asset] = i.amount;
            }
            for (const auto& o : p.t.outputs) out[o.asset] = *out[o.asset].add(o.amount);
            out[p.t.fee_asset] = *out[p.t.fee_asset].add(p.t.fee);
            check(in == out, what + ": inputs equal outputs plus the fee");
            check(std::is_sorted(p.t.inputs.begin(), p.t.inputs.end(),
                                 [](const auto& x, const auto& y) { return x.asset < y.asset; }),
                  what + ": inputs are in increasing asset order");
            check(p.t.fee != Amount(0), what + ": a fee is charged");
        }
    };

    int compared = 0, planned = 0, refused = 0;
    std::size_t widest = 0;

    for (int round = 0; round < 4000; ++round) {
        // An account of a few to a few hundred primes, with amounts that are often small enough to
        // force several inputs for one payment, and sometimes a single fat holding.
        const std::size_t count = 1 + rng() % (round % 7 == 0 ? 200 : 12);
        std::vector<wire::AccountHolding> hs;
        for (std::size_t i = 0; i < count; ++i) {
            wire::AccountHolding h;
            h.ring = (round % 11 == 0 && i % 3 == 0) ? 1 : 0;  // a ring holding must be ignored
            h.asset = Integer(1000003 + static_cast<long>(rng() % 100000) * 2);
            h.amount = Amount(rng() % (round % 5 == 0 ? 1000000 : 4000) + 200);
            h.index = 0;
            hs.push_back(h);
        }
        // Payments: one to a handful, to different people, of amounts that may or may not fit.
        // Up to a dozen payments, so plans span several transfers and the bookkeeping that carries
        // spent holdings from one transfer to the next is exercised, which is the subtle part.
        const std::size_t lines = 1 + rng() % 12;
        std::vector<PaymentLine> want;
        for (std::size_t i = 0; i < lines; ++i)
            want.push_back(PaymentLine{addressOf(static_cast<unsigned>(rng())), Amount(1 + rng() % 3000), i + 1});

        const Amount rate(1 + rng() % 30);
        // A small output limit forces a plan to break into several transfers.
        const std::size_t max_outputs = (round % 4 == 0) ? 1 + rng() % 4 : 1 + rng() % 120;
        const std::size_t max_inputs = 1 + rng() % 300;
        const std::size_t extra = rng() % 3;
        std::vector<std::uint64_t> nonces;
        for (std::size_t i = 0; i < lines + 4; ++i) nonces.push_back(7 + i);
        const std::string me = addressOf(42);
        const std::string network = (round % 3 == 0) ? "pcnext-testnet-9" : "pcnext-testnet-8";
        // Sometimes restrict to one asset, usually the first, occasionally one not held at all.
        std::string only;
        if (round % 13 == 0) only = hs[0].asset.get_str();
        if (round % 97 == 0) only = "7";

        std::string e1, e2;
        const auto was = reference::plan(hs, want, rate, max_outputs, max_inputs, nonces, me, only, network, e1, extra);
        const auto now = planPayment(hs, want, rate, max_outputs, max_inputs, nonces, me, only, network, e2, extra);

        std::string how;
        if (!same(was, now, how)) {
            check(false, "round " + std::to_string(round) + " plans differently: " + how);
            if (failures > 3) break;  // the first few are enough to see what changed
        } else {
            ++compared;
        }
        // Main-chain coins first: one payment they cover is planned exactly as if there were no ring coins.
        if (lines == 1 && only.empty() && !was.empty()) {
            std::string e3;
            check(same(was, planPayment(hs, want, rate, max_outputs, max_inputs, nonces, me, only, network, e3, extra,
                                        CoinChoice::mainThenRings()), how),
                  "round " + std::to_string(round) + ": ring coins change a payment that does not need them: " + how);
        }
        check(e1 == e2, "round " + std::to_string(round) + " gives the same error: \"" + e1 + "\" and \"" + e2 + "\"");

        if (now.empty()) {
            ++refused;
            check(!e2.empty(), "a refusal says why");
        } else {
            ++planned;
            widest = std::max(widest, now.size());
            sound(now, "round " + std::to_string(round));
            // A line is never split between transfers, and every line asked for is paid once.
            std::map<std::size_t, int> paid;
            for (const auto& p : now)
                for (std::size_t n : p.lines) ++paid[n];
            for (const auto& l : want) check(paid[l.number] == 1, "every line is paid exactly once");
            for (const auto& p : now) {
                check(p.t.outputs.size() <= max_outputs, "the output limit holds");
                check(p.t.inputs.size() <= max_inputs, "the input limit holds");
                check(p.t.network_id == network, "the network id is the one given");
                check(p.t.sender == me, "the sender is the one given");
            }
            // No ring holding is ever spent: the planner works on the main chain only.
            for (const auto& p : now)
                for (const auto& i : p.t.inputs) {
                    bool from_main = false;
                    for (const auto& h : hs)
                        if (h.ring == 0 && h.asset == i.asset) from_main = true;
                    check(from_main, "every input comes from a main-chain holding");
                }
        }
    }

    // Ring coins (2027-01-02). Accounts where one prime is held on the main chain and in two rings, at
    // several indexes, so a plan that confuses them cannot balance.
    int with_rings = 0, main_only = 0, short_of = 0;
    for (int round = 0; round < 3000; ++round) {
        std::map<AssetId, Amount> has;
        const std::size_t count = 1 + rng() % 40;
        for (std::size_t i = 0; i < count; ++i) {
            const std::uint64_t ring = rng() % 3;
            const AssetId x{ring, Integer(1009 + static_cast<long>(rng() % 12) * 2), ring ? static_cast<std::uint32_t>(rng() % 3) : 0};
            has[x] = Amount(1 + rng() % (ring ? 900 : 1000));
        }
        std::vector<wire::AccountHolding> hs;
        Amount main_total, total;
        for (const auto& [x, v] : has) {
            hs.push_back(wire::AccountHolding{x.ring, x.q, x.i, v});
            total = *total.add(v);
            if (x.isMain()) main_total = *main_total.add(v);
        }
        std::shuffle(hs.begin(), hs.end(), rng);
        std::vector<PaymentLine> want;
        Amount asked;
        for (std::size_t i = 0, n = 1 + (round % 3 ? 0 : rng() % 4); i < n; ++i) {
            want.push_back(PaymentLine{addressOf(static_cast<unsigned>(rng())), Amount(1 + rng() % (round % 5 ? 4000 : 60)), i + 1});
            asked = *asked.add(want.back().amount);
        }
        CoinChoice choice = CoinChoice::mainThenRings();
        if (round % 4 == 1) choice.ring = rng() % 3;
        const Amount rate(1 + rng() % 5);
        std::string error;
        const auto plan = planPayment(hs, want, rate, 1000, 1000, {1, 2, 3, 4, 5}, addressOf(42), "", "pcnext-testnet-9", error, 0, choice);
        const std::string at = "ring round " + std::to_string(round);
        if (plan.empty()) {
            ++short_of;
            check(!error.empty(), at + ": a refusal says why");
            continue;
        }
        std::map<AssetId, Amount> spent;
        Amount paid;
        bool any_ring = false;
        for (const auto& p : plan) {
            const Transfer& t = p.t;
            std::map<AssetId, Amount> in, out;
            bool ring_here = t.fee_ring != 0;
            for (std::size_t i = 0; i < t.inputs.size(); ++i) {
                const AssetId x{t.inputs[i].ring, t.inputs[i].asset, t.inputs[i].index};
                if (i) check(AssetId{t.inputs[i - 1].ring, t.inputs[i - 1].asset, t.inputs[i - 1].index} < x, at + ": inputs in increasing order");
                in[x] = t.inputs[i].amount;
                spent[x] = *spent[x].add(t.inputs[i].amount);
                ring_here = ring_here || x.ring != 0;
                check(!choice.ring || x.ring == *choice.ring, at + ": only the coins chosen");
            }
            for (const auto& o : t.outputs) {
                const AssetId x{o.ring, o.asset, o.index};
                out[x] = *out[x].add(o.amount);
                paid = *paid.add(o.amount);
            }
            const AssetId fee{t.fee_ring, t.fee_asset, t.fee_index};
            out[fee] = *out[fee].add(t.fee);
            check(in == out, at + ": every coin balances");
            check(!(t.fee < *rate.mul(t.outputs.size())), at + ": the fee covers the pieces");
            check(t.version == (ring_here ? kTransferVersionRings : kVersion1), at + ": the version fits the coins");
            any_ring = any_ring || ring_here;
        }
        check(paid == asked, at + ": the payments are paid in full");
        for (const auto& [x, v] : spent) check(has.count(x) && !(has[x] < v), at + ": no more than is held");
        if (any_ring && !choice.ring && plan.size() == 1)
            for (const auto& [x, v] : has)
                if (x.isMain()) check(spent.count(x) && spent[x] == v, at + ": ring coins only once the main-chain coins are spent");
        ++(any_ring ? with_rings : main_only);
    }
    check(with_rings > 300 && main_only > 300 && short_of > 100, "the ring rounds cover each case");
    std::printf("  ring coins: %d plans with ring coins, %d without, %d refused\n", with_rings, main_only, short_of);

    std::printf("  %d rounds compared, %d planned, %d refused for want of funds, widest plan %zu transfers\n", compared,
                planned, refused, widest);
    std::printf("payment plan: %s (%d checks)\n", failures == 0 ? "PASS" : "FAIL", checks);
    return failures == 0 ? 0 : 1;
}
