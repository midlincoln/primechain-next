// M3 banks, part 1 (monetary-layer.md, "Onboarding a bank", "Deposits are notes"; agreed 2026-12-06):
// BANK_FOUND, redemption, settlement and reserve moves, the deposit hook for transfers, and the deadline
// step that freezes a bank and pays from its reserve account. Form and signatures at submission; state
// at inclusion. Every check comes before the first change, so a refused bank transaction leaves the
// engine as it was.
#include "primechain_next/engine.hpp"
#include "primechain_next/merkle.hpp"

#include <set>
#include <stdexcept>

namespace primechain::next {
namespace {

std::optional<Amount> moneySum(const std::vector<NoteMoney>& money) {
    Amount total;
    for (const auto& m : money) {
        const auto sum = total.add(m.amount);
        if (!sum) return std::nullopt;
        total = *sum;
    }
    return total;
}

}  // namespace

bool Engine::checkMoneyForm(const std::vector<NoteMoney>& money, std::string& error) const {
    for (std::size_t i = 0; i < money.size(); ++i) {
        if (i > 0 && !(money[i - 1].asset < money[i].asset)) { error = "money must be in strictly increasing asset order"; return false; }
        if (money[i].amount == Amount{}) { error = "empty amount"; return false; }
        if (!primes_.count(money[i].asset)) { error = "unknown asset " + money[i].asset.get_str(); return false; }
    }
    const auto total = moneySum(money);
    if (!total || (total->raw() >> 100)) { error = "amount overflow"; return false; }
    return true;
}

bool Engine::checkBankForm(const BankTx& b, std::string& error) const {
    if (b.version != kVersion1) { error = "unsupported bank version"; return false; }
    if (b.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (b.signer.empty()) { error = "missing signer"; return false; }
    if (b.nonce == 0) { error = "nonces start at 1"; return false; }
    if (b.fee < Amount::fromRaw(parameter(Param::MinFee))) { error = "fee below minimum"; return false; }
    if (!primes_.count(b.fee_asset)) { error = "unknown fee asset"; return false; }
    if (b.name.size() > kMaxBankName) { error = "bank name too long"; return false; }
    if (!checkMoneyForm(b.money, error)) return false;
    const bool found = b.kind == BankKind::Found;
    if (!found && (!b.name.empty() || !b.founders.empty() || !b.roles.empty() || !b.cosigners.empty())) {
        error = "only a founding names founders, roles and co-signers";
        return false;
    }
    switch (b.kind) {
    case BankKind::Found: {
        if (b.bank != Hash256{} || b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{} || !b.money.empty()) {
            error = "a founding names only the bank's name, founders and roles";
            return false;
        }
        if (b.founders.empty() || b.founders.size() > kMaxBankFounders) { error = "a bank has 1 to 64 founders"; return false; }
        if (b.founders.front().address != b.signer) { error = "the first founder signs the founding"; return false; }
        std::set<Address> seen;
        Amount capital;
        for (const auto& f : b.founders) {
            if (f.address.empty() || !seen.insert(f.address).second) { error = "founders must be distinct"; return false; }
            if (f.contribution.empty()) { error = "every founder contributes"; return false; }
            if (!checkMoneyForm(f.contribution, error)) return false;
            const auto sum = capital.add(*moneySum(f.contribution));
            if (!sum || (sum->raw() >> 100)) { error = "capital overflow"; return false; }
            capital = *sum;
        }
        bool deposit = false, operations = false;
        std::set<Address> role_seen;
        for (const auto& r : b.roles) {
            if (r.address.empty() || !role_seen.insert(r.address).second) { error = "role addresses must be distinct"; return false; }
            deposit |= r.role == BankRole::Deposit;
            operations |= r.role == BankRole::Operations;
        }
        if (!deposit || !operations) { error = "a bank needs a deposit address and an operations address"; return false; }
        if (b.roles.size() > kMaxBankRoles) { error = "too many role addresses"; return false; }
        // Every founder and role address signs (the cosigners in address order, then the signer).
        const auto want = bankFoundCosigners(b);
        if (b.cosigners.size() != want.size()) { error = "every founder and role address must sign"; return false; }
        const Bytes payload = bankSigningPayload(b);
        if (!checkSigned(payload, b.signer, b.public_key, b.signature, error)) return false;
        for (std::size_t i = 0; i < want.size(); ++i) {
            const auto& s = b.cosigners[i];
            if (s.address != want[i]) { error = "co-signers must be every founder and role address, in address order"; return false; }
            if (!checkSigned(payload, s.address, s.key, s.signature, error)) {
                error = s.address + ": " + error;
                return false;
            }
        }
        return true;
    }
    case BankKind::Redeem:
        if (b.bank == Hash256{} || b.amount == Amount{} || (b.amount.raw() >> 100) || b.payee.empty()) {
            error = "a redemption names the bank, an amount and a payee";
            return false;
        }
        if (b.redemption != Hash256{} || !b.money.empty()) { error = "a redemption carries no money"; return false; }
        break;
    case BankKind::Settle:
        if (b.bank == Hash256{} || b.redemption == Hash256{} || b.money.empty()) {
            error = "a settlement names the bank, the redemption and the money";
            return false;
        }
        if (b.amount != Amount{} || !b.payee.empty()) { error = "a settlement pays the redemption's payee"; return false; }
        break;
    case BankKind::Reserve:
        if (b.bank == Hash256{} || b.money.empty()) { error = "a reserve move names the bank and the money"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{}) { error = "a reserve move names only the money"; return false; }
        break;
    default:
        error = "unknown bank transaction kind";
        return false;
    }
    return checkSigned(bankSigningPayload(b), b.signer, b.public_key, b.signature, error);
}

bool Engine::submitBank(const BankTx& b, std::string& error) {
    if (pending_banks_.size() >= parameter(Param::TransfersPerBlock)) {  // as transfers: at most [8] waiting
        error = "busy: the mempool holds the most bank transactions parameter 8 allows";
        return false;
    }
    if (!checkBankForm(b, error)) return false;
    if (b.nonce <= nonce(b.signer)) { error = "nonce already used"; return false; }
    pending_banks_.push_back(b);
    return true;
}

bool Engine::isOperations(const Hash256& bank, const Address& a) const {
    const auto it = banks_.banks.find(bank);
    if (it == banks_.banks.end()) return false;
    for (const auto& r : it->second.roles)
        if (r.address == a && r.role == BankRole::Operations) return true;
    return false;
}

bool Engine::applyBank(const BankTx& b, std::string& error) {
    const std::uint64_t h = height_ + 1;  // the block being sealed
    if (b.nonce != nonce(b.signer) + 1) { error = "nonce out of order"; return false; }
    const AssetId fee_x = AssetId::main(b.fee_asset);
    const Hash256 item = sha3(encode(b));
    // Who pays what to whom; all checked before any change.
    struct Payment { Address from; Address to; std::vector<NoteMoney> money; };
    std::vector<Payment> payments;
    std::vector<const BankFounder*> stays;  // a founder who is the operations address: checked, not moved
    Hash256 bank_id{};
    switch (b.kind) {
    case BankKind::Found: {
        bank_id = bankId(b);
        if (banks_.banks.count(bank_id)) { error = "bank already founded"; return false; }
        Amount capital;
        for (const auto& f : b.founders) capital = *capital.add(*moneySum(f.contribution));
        if (capital < Amount::fromRaw(parameter(Param::BankMinCapital))) { error = "capital below parameter 83"; return false; }
        for (const auto& r : b.roles) {
            if (bankRoleOf(banks_, r.address)) { error = r.address + " already has a role at a bank"; return false; }
        }
        Address operations;
        for (const auto& r : b.roles)
            if (r.role == BankRole::Operations) { operations = r.address; break; }
        for (const auto& f : b.founders)
            if (f.address != operations) payments.push_back({f.address, operations, f.contribution});
            else stays.push_back(&f);
        break;
    }
    case BankKind::Redeem: {
        const auto it = banks_.banks.find(b.bank);
        if (it == banks_.banks.end()) { error = "unknown bank"; return false; }
        const auto d = it->second.deposits.find(b.signer);
        if (d == it->second.deposits.end() || d->second < b.amount) { error = "deposits at this bank below the amount"; return false; }
        if (banks_.redemptions.count(redemptionId(b))) { error = "redemption already made"; return false; }
        break;
    }
    case BankKind::Settle: {
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank settles"; return false; }
        const auto it = banks_.redemptions.find(b.redemption);
        if (it == banks_.redemptions.end() || it->second.bank != b.bank) { error = "unknown or paid redemption"; return false; }
        if (*moneySum(b.money) != it->second.amount) { error = "a settlement pays exactly what is owed"; return false; }
        payments.push_back({b.signer, it->second.payee, b.money});
        break;
    }
    case BankKind::Reserve:
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank moves reserves"; return false; }
        payments.push_back({b.signer, reserveAddress(b.bank), b.money});
        break;
    }
    // Balances: per payer, per asset (the signer's fee included).
    std::map<Address, std::map<AssetId, Amount>> need;
    need[b.signer][fee_x] = b.fee;
    for (const auto& p : payments)
        for (const auto& m : p.money) {
            auto& slot = need[p.from][AssetId::main(m.asset)];
            const auto sum = slot.add(m.amount);
            if (!sum) { error = "amount overflow"; return false; }
            slot = *sum;
        }
    for (const auto& [who, assets] : need)
        for (const auto& [x, amount] : assets)
            if (ledger_.owned(x, who) < amount) { error = who + ": insufficient balance in asset " + x.str(); return false; }
    for (const BankFounder* f : stays) {  // its contribution must exist too, beside what it pays (review 2026-12-06)
        std::map<AssetId, Amount> held;
        if (const auto it = need.find(f->address); it != need.end()) held = it->second;
        for (const auto& m : f->contribution) {
            auto& slot = held[AssetId::main(m.asset)];
            const auto sum = slot.add(m.amount);
            if (!sum) { error = "amount overflow"; return false; }
            slot = *sum;
        }
        for (const auto& [x, amount] : held)
            if (ledger_.owned(x, f->address) < amount) { error = f->address + ": contribution not held in asset " + x.str(); return false; }
    }

    // Keys (the form check matched each to its address, so registering cannot fail).
    if (!b.public_key.empty() && !registerKey(b.signer, b.public_key, error)) throw std::logic_error("bank key: " + error);
    for (const auto& s : b.cosigners)
        if (!s.key.empty() && !registerKey(s.address, s.key, error)) throw std::logic_error("bank co-signer key: " + error);

    // Money: every payer but the signer first (no fee), then the signer with the fee.
    std::vector<AssetId> touched;
    auto pay = [&](const Address& from, bool with_fee) {
        std::vector<std::pair<AssetId, Amount>> debits;
        std::vector<AssetLedger::Credit> credits;
        for (const auto& p : payments) {
            if (p.from != from) continue;
            for (const auto& m : p.money) credits.push_back({AssetId::main(m.asset), p.to, m.amount});
        }
        for (const auto& [x, a] : need[from])  // the outputs plus, for the signer, the fee (as transfers)
            if (a != Amount{}) debits.emplace_back(x, a);
        if (policy_.report_changes) {
            for (const auto& c : credits) {
                noteChange(BalanceChange::Kind::Sent, from, c.asset, true, c.amount, item);
                noteChange(BalanceChange::Kind::Received, c.receiver, c.asset, false, c.amount, item);
            }
            if (with_fee) noteChange(BalanceChange::Kind::Fee, from, fee_x, true, b.fee, item);
        }
        const SpendRefusal r = ledger_.spend(from, debits, credits, fee_x, with_fee ? b.fee : Amount{}, h);
        if (r != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a checked bank transaction: ") + refusalText(r));
        for (const auto& [x, a] : need[from]) touched.push_back(x);
    };
    for (const auto& [who, assets] : need)
        if (who != b.signer) pay(who, false);
    pay(b.signer, true);
    setNonce(b.signer, b.nonce);
    for (const auto& x : touched) refreshAsset(x);

    // The bank table.
    finance_root_cache_.reset();
    switch (b.kind) {
    case BankKind::Found: {
        Bank bank;
        bank.name = b.name;
        bank.registered = h;
        for (const auto& f : b.founders) bank.owners.emplace_back(f.address, *moneySum(f.contribution));
        bank.roles = b.roles;
        banks_.banks.emplace(bank_id, std::move(bank));
        break;
    }
    case BankKind::Redeem: {
        auto& deposits = banks_.banks.at(b.bank).deposits;
        auto d = deposits.find(b.signer);
        d->second = *d->second.sub(b.amount);
        if (d->second == Amount{}) deposits.erase(d);
        banks_.redemptions.emplace(redemptionId(b), Redemption{b.bank, b.signer, b.payee, b.amount, h + parameter(Param::RedeemDeadline)});
        break;
    }
    case BankKind::Settle:
        banks_.redemptions.erase(b.redemption);
        break;
    case BankKind::Reserve:
        reserve_moved_.insert(b.bank);  // the deadline step retries this bank's overdue redemptions now
        break;
    }
    return true;
}

// A transfer's deposit part (called by applyTransfer before any change): outputs to a bank's deposit
// address must be main-chain primes and the bank must be active; the sender gets that much deposit.
bool Engine::checkDeposits(const Transfer& t, std::string& error) const {
    if (banks_.banks.empty()) return true;
    for (const auto& out : t.outputs) {
        const auto role = bankRoleOf(banks_, out.receiver);
        if (!role || role->second != BankRole::Deposit) continue;
        const Bank& bank = banks_.banks.at(role->first);
        if (!bankActive(bank, height_ + 1, parameter(Param::BankWaiting))) {
            error = bank.frozen ? "the bank is frozen: it takes no deposits" : "the bank is not active yet (parameter 84)";
            return false;
        }
        if (out.ring != 0) { error = "deposits are made in main-chain primes"; return false; }
        if (const auto own = bankRoleOf(banks_, t.sender); own && own->first == role->first) {
            error = "a bank does not deposit with itself";
            return false;
        }
    }
    return true;
}

void Engine::creditDeposits(const Transfer& t) {
    if (banks_.banks.empty()) return;
    for (const auto& out : t.outputs) {
        const auto role = bankRoleOf(banks_, out.receiver);
        if (!role || role->second != BankRole::Deposit) continue;
        auto& slot = banks_.banks.at(role->first).deposits[t.sender];
        slot = *slot.add(out.amount);  // bounded by the primes that exist
        finance_root_cache_.reset();
    }
}

// The deadline step, once per main block after its transactions: a redemption past its deadline
// freezes its bank and is paid from the bank's reserve account, oldest deadline first, as far as the
// reserve reaches; what it does not reach stays owed (paid as the reserve refills, or by the bank).
void Engine::settleOverdueRedemptions() {
    if (banks_.redemptions.empty()) return;
    const std::uint64_t h = height_ + 1;
    std::vector<std::pair<std::uint64_t, Hash256>> overdue;
    // A redemption is tried in the first block after its deadline, whenever its bank moves primes into its
    // reserve, and every kOverdueRetry blocks (gifts sent to the reserve by transfer), so an unpaid one costs
    // nothing in the blocks between (review 2026-12-06).
    constexpr std::uint64_t kOverdueRetry = 100;
    for (const auto& [id, r] : banks_.redemptions)
        if (r.due < h && (r.due + 1 == h || reserve_moved_.count(r.bank) || (h - r.due - 1) % kOverdueRetry == 0))
            overdue.emplace_back(r.due, id);
    reserve_moved_.clear();
    if (overdue.empty()) return;
    std::sort(overdue.begin(), overdue.end());
    finance_root_cache_.reset();
    std::vector<AssetId> main_assets;
    for (const auto& x : ledger_.movedAssets())
        if (x.isMain()) main_assets.push_back(x);
    for (const auto& [due, id] : overdue) {
        Redemption& r = banks_.redemptions.at(id);
        Bank& bank = banks_.banks.at(r.bank);
        if (!bank.frozen) {
            bank.frozen = true;
            bank.frozen_at = h;
        }
        const Address reserve = reserveAddress(r.bank);
        std::vector<std::pair<AssetId, Amount>> debits;
        std::vector<AssetLedger::Credit> credits;
        Amount left = r.amount;
        for (const auto& x : main_assets) {
            if (left == Amount{}) break;
            const Amount have = ledger_.owned(x, reserve);
            if (have == Amount{}) continue;
            const Amount take = have < left ? have : left;
            debits.emplace_back(x, take);
            credits.push_back({x, r.payee, take});
            left = *left.sub(take);
        }
        if (credits.empty()) continue;
        if (policy_.report_changes)
            for (const auto& c : credits) {
                noteChange(BalanceChange::Kind::Sent, reserve, c.asset, true, c.amount, id);
                noteChange(BalanceChange::Kind::Received, c.receiver, c.asset, false, c.amount, id);
            }
        const SpendRefusal refused = ledger_.spend(reserve, debits, credits, debits.front().first, Amount{}, h);
        if (refused != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a reserve payment: ") + refusalText(refused));
        for (const auto& [x, a] : debits) refreshAsset(x);
        if (left == Amount{}) banks_.redemptions.erase(id);
        else r.amount = left;
    }
}

}  // namespace primechain::next
