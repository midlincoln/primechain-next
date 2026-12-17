#include "primechain_next/banks.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <set>

namespace primechain::next {

std::optional<std::pair<Hash256, BankRole>> bankRoleOf(const BankTable& t, const Address& a) {
    for (const auto& [id, b] : t.banks)
        for (const auto& r : b.roles)
            if (r.address == a) return std::make_pair(id, r.role);
    return std::nullopt;
}

std::vector<Address> bankFoundCosigners(const BankTx& b) {
    std::set<Address> all;
    for (const auto& f : b.founders) all.insert(f.address);
    for (const auto& r : b.roles) all.insert(r.address);
    all.erase(b.signer);
    return {all.begin(), all.end()};
}

bool bankActive(const Bank& b) { return b.active && !b.frozen; }

Amount reserveShare(const Amount& amount, std::uint64_t rho) {
    const u128 x = amount.raw();
    return Amount::fromRaw(x / 10000 * rho + (x % 10000 * rho + 9999) / 10000);
}

Amount termInterest(const Amount& amount, std::uint64_t rate, std::uint64_t blocks) {
    // rate <= ~110,000 (capped interbank mean plus spread) and blocks <= 10^7: n < 2^41; d < 2^36. Split so nothing wraps.
    const u128 d = u128(10000) * kBlocksPerYear, n = u128(rate) * blocks, x = amount.raw();
    return Amount::fromRaw(x / d * n + x % d * n / d);
}

Amount fedLoanOwed(const FedLoan& l, std::uint64_t height) {
    const std::uint64_t to = std::max(height, l.least);
    auto owed = l.principal.add(l.interest);
    if (owed && to > l.since) owed = owed->add(termInterest(l.principal, l.rate, to - l.since));
    return owed ? *owed : Amount::max();
}

void fedLoanPay(FedLoan& l, const Amount& paid, std::uint64_t height) {
    if (paid == Amount{}) return;
    const Amount interest = *fedLoanOwed(l, height).sub(l.principal);
    if (paid < interest) {
        l.interest = *interest.sub(paid);
    } else {
        l.interest = Amount{};
        l.principal = *l.principal.sub(*paid.sub(interest));
    }
    l.since = std::max(height, l.least);
}

std::uint64_t interbankSample(const Amount& total, const Amount& price, std::uint64_t term) {
    const u128 t = total.raw(), p = price.raw();
    u128 gain_ppm = t > p ? (t - p) * 1000000 / p : 0;  // both below 2^101: below 2^121
    gain_ppm = std::min<u128>(gain_ppm, 100000000);     // 10,000%
    return static_cast<std::uint64_t>(std::min<u128>(gain_ppm * kBlocksPerYear / (static_cast<u128>(term) * 100), 100000));
}

std::uint64_t interbankRate(const BankTable& t) {
    if (t.interbank.empty()) return 0;
    std::vector<std::uint64_t> v = t.interbank;
    std::sort(v.begin(), v.end());
    const std::size_t m = v.size() / 2;
    return v.size() % 2 ? v[m] : (v[m - 1] + v[m]) / 2;  // the median (each sample at most 100,000)
}

bool sharesOwner(const Bank& x, const Bank& y) {
    for (const auto& [a, s] : x.owners)
        for (const auto& [b, t] : y.owners)
            if (a == b) return true;
    return false;
}

std::uint64_t discountRate(const BankTable& t, std::uint64_t spread, std::uint64_t floor) {
    // The median plus the spread, at least the floor and at most four times it (the founder, 2026-12-07:
    // the cap keeps a few cheap notes from setting the Fed's rate).
    return std::min(std::max(interbankRate(t) + spread, floor), 4 * floor);
}

bool notePledged(const BankTable& t, const Hash256& note) {
    for (const auto& [id, l] : t.loans)
        for (const auto& n : l.notes)
            if (n == note) return true;
    return false;
}

Amount bankInterest(const Amount& balance, std::uint64_t rate) {
    // Split so nothing wraps for any balance (rate <= 10,000 and the period 100: factors below 2^21).
    const u128 d = u128(10000) * kBlocksPerYear, n = u128(rate) * kBankPeriod, x = balance.raw();
    return Amount::fromRaw(x / d * n + x % d * n / d);
}

std::optional<Amount> fxPrice(const BankTable& t, std::uint64_t currency) {
    const auto it = t.fx_prices.find(currency);
    if (it == t.fx_prices.end() || it->second.empty()) return std::nullopt;
    std::vector<Amount> v;
    for (const auto& x : it->second) v.push_back(x.price);
    std::sort(v.begin(), v.end());
    const std::size_t m = v.size() / 2;
    if (v.size() % 2) return v[m];
    return Amount::fromRaw((v[m - 1].raw() + v[m].raw()) / 2);  // each below 2^100
}

void addFxLock(BankTable& t, const Hash256& id, FxLock lock) {
    if (!lock.disputed) t.fx_due.emplace(lock.due, id);
    ++t.fx_open[lock.bank];
    ++t.fx_open_by[{lock.bank, lock.customer}];
    t.fx_locks.emplace(id, std::move(lock));
}

void eraseFxLock(BankTable& t, const Hash256& id) {
    const auto it = t.fx_locks.find(id);
    if (it == t.fx_locks.end()) return;
    const FxLock& l = it->second;
    t.fx_due.erase({l.due, id});
    if (--t.fx_open[l.bank] == 0) t.fx_open.erase(l.bank);
    const std::pair<Hash256, Address> key{l.bank, l.customer};
    if (--t.fx_open_by[key] == 0) t.fx_open_by.erase(key);
    t.fx_locks.erase(it);
}

void setFxDue(BankTable& t, const Hash256& id, std::uint64_t due, bool disputed) {
    FxLock& l = t.fx_locks.at(id);
    t.fx_due.erase({l.due, id});
    l.due = due;
    l.disputed = disputed;
    if (!disputed) t.fx_due.emplace(due, id);
}

Amount bankCapital(const Bank& b) {
    Amount total;
    for (const auto& [a, x] : b.owners) total = *total.add(x);  // below 2^100 together (checked at founding)
    return total;
}

Amount bankDeposits(const Bank& b) {
    Amount total;
    for (const auto& [a, x] : b.deposits) total = *total.add(x);  // bounded by the primes paid in
    return total;
}

void encode(Writer& w, const BankTable& t) {
    w.varint(t.banks.size());
    for (const auto& [id, b] : t.banks) {
        w.hash(id);
        w.text(b.name);
        w.varint(b.registered);
        w.varint(b.owners.size());
        for (const auto& [a, x] : b.owners) {
            w.text(a);
            w.amount(x);
        }
        w.varint(b.charter.pass_bp);
        w.varint(b.charter.close_bp);
        w.u8(b.charter.new_members ? 1 : 0);
        w.u8(b.charter.leaving ? 1 : 0);
        w.u8(b.charter.transferable ? 1 : 0);
        w.varint(b.roles.size());
        for (const auto& r : b.roles) {
            w.u8(static_cast<std::uint8_t>(r.role));
            w.text(r.address);
        }
        w.u8(b.frozen ? 1 : 0);
        w.varint(b.frozen_at);
        w.varint(b.deposits.size());
        for (const auto& [a, x] : b.deposits) {
            w.text(a);
            w.amount(x);
        }
        w.u8(b.active ? 1 : 0);
        w.u8(b.reserve_short ? 1 : 0);
        w.amount(b.fed_shares);
        w.varint(b.rate);
        w.varint(b.next_rate);
        w.varint(b.next_rate_at);
        w.varint(b.fresh.size());
        for (const auto& [a, x] : b.fresh) {
            w.text(a);
            w.amount(x);
        }
        w.varint(b.fx.size());
        for (const auto& [c, p] : b.fx) {
            w.varint(c);
            w.amount(p.bought);
            w.amount(p.sold);
        }
        w.varint(b.fx_disputes);
        w.varint(b.fx_claims);
        w.text(b.endpoint);
        w.bytes(b.service_key);
    }
    w.varint(t.redemptions.size());
    for (const auto& [id, r] : t.redemptions) {
        w.hash(id);
        w.hash(r.bank);
        w.text(r.customer);
        w.text(r.payee);
        w.amount(r.amount);
        w.varint(r.due);
    }
    w.varint(t.loans.size());
    for (const auto& [id, l] : t.loans) {
        w.hash(id);
        w.hash(l.bank);
        w.text(l.borrower);
        w.amount(l.principal);
        w.amount(l.interest);
        w.varint(l.rate);
        w.varint(l.since);
        w.varint(l.least);
        w.varint(l.due);
        w.varint(l.notes.size());
        for (const auto& n : l.notes) w.hash(n);
    }
    w.varint(t.interbank.size());
    for (auto x : t.interbank) w.varint(x);
    w.varint(t.fx_locks.size());
    for (const auto& [id, l] : t.fx_locks) {
        w.hash(id);
        w.hash(l.bank);
        w.text(l.customer);
        w.varint(l.currency);
        w.amount(l.other_amount);
        w.varint(l.money.size());
        for (const auto& m : l.money) {
            w.integer(m.asset);
            w.amount(m.amount);
        }
        w.hash(l.quote);
        w.varint(l.deadline);
        w.varint(l.filled_at);
        w.hash(l.other_tx);
        w.u8(l.disputed ? 1 : 0);
        w.varint(l.due);
    }
    w.varint(t.fx_prices.size());
    for (const auto& [c, v] : t.fx_prices) {
        w.varint(c);
        w.varint(v.size());
        for (const auto& x : v) {
            w.hash(x.bank);
            w.amount(x.price);
        }
    }
}

namespace {
bool flag(Reader& r, bool& out) {
    std::uint8_t v = 0;
    if (!r.u8(v) || v > 1) return false;
    out = v == 1;
    return true;
}
}  // namespace

bool decode(Reader& r, BankTable& t, std::size_t max_text) {
    t = BankTable{};
    std::uint64_t n = 0;
    if (!r.varint(n) || n > r.remaining()) return false;
    for (std::uint64_t i = 0; i < n; ++i) {
        Hash256 id{};
        Bank b;
        std::uint64_t count = 0, pass = 0, close = 0;
        if (!r.hash(id) || !r.text(b.name, kMaxBankName) || !r.varint(b.registered) || !r.varint(count) || count > r.remaining())
            return false;
        for (std::uint64_t j = 0; j < count; ++j) {
            Address a;
            Amount x;
            if (!r.text(a, max_text) || !r.amount(x)) return false;
            b.owners.emplace_back(std::move(a), x);
        }
        if (!r.varint(pass) || !r.varint(close) || pass > 10000 || close > 10000 || !flag(r, b.charter.new_members) ||
            !flag(r, b.charter.leaving) || !flag(r, b.charter.transferable) || !r.varint(count) || count > r.remaining())
            return false;
        b.charter.pass_bp = static_cast<std::uint32_t>(pass);
        b.charter.close_bp = static_cast<std::uint32_t>(close);
        for (std::uint64_t j = 0; j < count; ++j) {
            std::uint8_t role = 0;
            BankRoleAddress a;
            if (!r.u8(role) || role < 1 || role > 2 || !r.text(a.address, max_text)) return false;
            a.role = static_cast<BankRole>(role);
            b.roles.push_back(std::move(a));
        }
        if (!flag(r, b.frozen) || !r.varint(b.frozen_at) || !r.varint(count) || count > r.remaining()) return false;
        for (std::uint64_t j = 0; j < count; ++j) {
            Address a;
            Amount x;
            if (!r.text(a, max_text) || !r.amount(x) || !b.deposits.emplace(std::move(a), x).second) return false;
        }
        if (!flag(r, b.active) || !flag(r, b.reserve_short) || !r.amount(b.fed_shares) || !r.varint(b.rate) || !r.varint(b.next_rate) || !r.varint(b.next_rate_at) ||
            b.rate > kMaxBankRate || b.next_rate > kMaxBankRate || !r.varint(count) || count > r.remaining())
            return false;
        for (std::uint64_t j = 0; j < count; ++j) {
            Address a;
            Amount x;
            if (!r.text(a, max_text) || !r.amount(x) || !b.fresh.emplace(std::move(a), x).second) return false;
        }
        if (!r.varint(count) || count > r.remaining()) return false;
        for (std::uint64_t j = 0; j < count; ++j) {
            std::uint64_t c = 0;
            FxPosition p;
            if (!r.varint(c) || !r.amount(p.bought) || !r.amount(p.sold) || !b.fx.emplace(c, p).second) return false;
        }
        if (!r.varint(b.fx_disputes) || !r.varint(b.fx_claims) || !r.text(b.endpoint, kMaxBankName) ||
            !r.bytes(b.service_key, kMaxServiceKey))
            return false;
        if (!t.banks.emplace(id, std::move(b)).second) return false;
    }
    if (!r.varint(n) || n > r.remaining()) return false;
    for (std::uint64_t i = 0; i < n; ++i) {
        Hash256 id{};
        Redemption x;
        if (!r.hash(id) || !r.hash(x.bank) || !r.text(x.customer, max_text) || !r.text(x.payee, max_text) || !r.amount(x.amount) ||
            !r.varint(x.due) || !t.redemptions.emplace(id, std::move(x)).second)
            return false;
    }
    if (!r.varint(n) || n > r.remaining()) return false;
    for (std::uint64_t i = 0; i < n; ++i) {
        Hash256 id{};
        FedLoan l;
        std::uint64_t count = 0;
        if (!r.hash(id) || !r.hash(l.bank) || !r.text(l.borrower, max_text) || !r.amount(l.principal) || !r.amount(l.interest) ||
            !r.varint(l.rate) || !r.varint(l.since) || !r.varint(l.least) || !r.varint(l.due) ||
            !r.varint(count) || count > kMaxPledgedNotes || count > r.remaining())
            return false;
        l.notes.assign(count, Hash256{});
        for (auto& h : l.notes)
            if (!r.hash(h)) return false;
        if (!t.loans.emplace(id, std::move(l)).second) return false;
    }
    if (!r.varint(n) || n > kInterbankSamples) return false;
    t.interbank.assign(n, 0);
    for (auto& x : t.interbank)
        if (!r.varint(x)) return false;
    if (!r.varint(n) || n > r.remaining()) return false;
    for (std::uint64_t i = 0; i < n; ++i) {
        Hash256 id{};
        FxLock l;
        std::uint64_t count = 0;
        if (!r.hash(id) || !r.hash(l.bank) || !r.text(l.customer, max_text) || !r.varint(l.currency) || !r.amount(l.other_amount) ||
            !r.varint(count) || count > r.remaining())
            return false;
        for (std::uint64_t j = 0; j < count; ++j) {
            NoteMoney m;
            if (!r.integer(m.asset) || !r.amount(m.amount)) return false;
            l.money.push_back(std::move(m));
        }
        if (!r.hash(l.quote) || !r.varint(l.deadline) || !r.varint(l.filled_at) || !r.hash(l.other_tx) || !flag(r, l.disputed) ||
            !r.varint(l.due))
            return false;
        if (t.fx_locks.count(id)) return false;
        addFxLock(t, id, std::move(l));
    }
    if (!r.varint(n) || n > r.remaining()) return false;
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint64_t c = 0, count = 0;
        if (!r.varint(c) || !r.varint(count) || count > kFxPriceSamples) return false;
        std::vector<FxSample> v(count);
        for (auto& x : v)
            if (!r.hash(x.bank) || !r.amount(x.price)) return false;
        if (!t.fx_prices.emplace(c, std::move(v)).second) return false;
    }
    return true;
}

Hash256 banksRoot(const BankTable& t) {
    if (t.empty()) return Hash256{};
    Writer w;
    w.text("primechain-next/finance-banks");
    encode(w, t);
    return sha3(w.data());
}

Hash256 financeRoot(const NoteTable& notes, const BankTable& banks) {
    if (banks.empty()) return financeRoot(notes);
    Writer w;
    w.text("primechain-next/finance");
    w.hash(financeRoot(notes));
    w.hash(banksRoot(banks));
    return sha3(w.data());
}

}  // namespace primechain::next
