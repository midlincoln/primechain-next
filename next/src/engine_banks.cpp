// M3 banks, part 1 (monetary-layer.md, "Onboarding a bank", "Deposits are notes"; agreed 2026-12-06):
// BANK_FOUND, redemption, settlement and reserve moves, the deposit hook for transfers, and the deadline
// step that freezes a bank and pays from its reserve account. Part 2 (the founder's answers of
// 2026-12-07): reserve releases above rho, deposit rates with notice before a cut, interest credits, the
// bank's own capital after its reserve, unfreezing once nothing is overdue, and the activation checks. Form and signatures at submission; state
// at inclusion. Every check comes before the first change, so a refused bank transaction leaves the
// engine as it was.
#include "primechain_next/engine.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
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
    if (b.kind != BankKind::Rate && b.rate != 0) { error = "only a rate change names a rate"; return false; }
    if (b.kind != BankKind::Borrow && !b.notes.empty()) { error = "only a Fed loan pledges notes"; return false; }
    if (b.kind != BankKind::Repay && b.loan != Hash256{}) { error = "only a repayment names a loan"; return false; }
    const bool fx = b.kind == BankKind::FxTrade || b.kind == BankKind::FxFill || b.kind == BankKind::FxDispute;
    if (!fx && (b.currency != 0 || b.side != 0 || b.other_amount != Amount{} || b.quote != Hash256{} || b.other_tx != Hash256{} ||
                b.trade != Hash256{} || !b.evidence.empty())) {
        error = "only FX transactions name FX fields";
        return false;
    }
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
    case BankKind::Release:
        if (b.bank == Hash256{} || b.money.empty()) { error = "a reserve release names the bank and the money"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{}) { error = "a reserve release names only the money"; return false; }
        break;
    case BankKind::Rate:
        if (b.bank == Hash256{}) { error = "a rate change names the bank"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{} || !b.money.empty()) {
            error = "a rate change names only the rate";
            return false;
        }
        if (b.rate > kMaxBankRate) { error = "a deposit rate is at most 100% a year"; return false; }
        break;
    case BankKind::Borrow: {
        if (b.bank == Hash256{} || b.amount == Amount{} || (b.amount.raw() >> 100) || b.notes.empty() || b.notes.size() > kMaxPledgedNotes) {
            error = "a Fed loan names the bank, an amount and 1 to 64 notes";
            return false;
        }
        if (!b.payee.empty() || b.redemption != Hash256{} || !b.money.empty()) { error = "a Fed loan names only the amount and the notes"; return false; }
        std::set<Hash256> seen(b.notes.begin(), b.notes.end());
        if (seen.size() != b.notes.size()) { error = "pledged notes must be distinct"; return false; }
        break;
    }
    case BankKind::Repay:
        if (b.bank == Hash256{} || b.loan == Hash256{} || b.money.empty()) { error = "a repayment names the bank, the loan and the money"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{}) { error = "a repayment names only the loan and the money"; return false; }
        break;
    case BankKind::FxTrade: {
        if (b.bank == Hash256{} || !fxCurrencyKnown(b.currency) || (b.side != kFxCustomerBuys && b.side != kFxCustomerSells) ||
            b.other_amount == Amount{} || (b.other_amount.raw() >> 63) || b.quote == Hash256{} || b.money.empty() || b.money.size() > 16) {
            error = "an FX trade names the bank, a known currency, a side, both amounts and the quote";
            return false;
        }
        if (b.amount != Amount{} || b.redemption != Hash256{} || b.trade != Hash256{} || !b.evidence.empty()) {
            error = "an FX trade names only the trade";
            return false;
        }
        if (b.side == kFxCustomerSells && (b.payee.empty() || b.other_tx == Hash256{})) {
            error = "when the customer sells, the bank pays the customer's address and names their payment";
            return false;
        }
        if (b.side == kFxCustomerBuys && (!b.payee.empty() || b.other_tx != Hash256{})) {
            error = "when the customer buys, their primes are locked; the bank names its payment in the fill";
            return false;
        }
        break;
    }
    case BankKind::FxFill:
        if (b.bank == Hash256{} || b.trade == Hash256{}) { error = "an FX fill names the bank and the trade"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{} || !b.money.empty() || b.currency != 0 || b.side != 0 ||
            b.other_amount != Amount{} || b.quote != Hash256{} || !b.evidence.empty()) {
            error = "an FX fill names only the trade and the other chain's transaction";
            return false;
        }
        break;
    case BankKind::FxDispute:
        if (b.bank == Hash256{} || b.evidence.empty()) { error = "an FX dispute names the bank and carries the evidence"; return false; }
        if (b.amount != Amount{} || !b.payee.empty() || b.redemption != Hash256{} || !b.money.empty() || b.side != 0 ||
            b.other_amount != Amount{}) {
            error = "an FX dispute names only the trade or the quote and payment, and the evidence";
            return false;
        }
        if (b.trade == Hash256{} && (!fxCurrencyKnown(b.currency) || b.quote == Hash256{} || b.other_tx == Hash256{})) {
            error = "a dispute without a locked trade names the currency, the quote and the customer's payment";
            return false;
        }
        if (b.trade != Hash256{} && (b.currency != 0 || b.quote != Hash256{} || b.other_tx != Hash256{})) {
            error = "a dispute of a locked trade names only the trade";
            return false;
        }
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
    case BankKind::Release: {
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank releases reserves"; return false; }
        const Bank& bank = banks_.banks.at(b.bank);
        if (bank.frozen) { error = "the bank is frozen: its reserve is kept for its customers"; return false; }
        // What stays must cover parameter 62 (rho) of the deposits, rounded up; redemptions not yet paid
        // count as deposits (review 2026-12-07: else a bank could release the reserve its redemptions need).
        const Amount held = reserveHeld(b.bank), out = *moneySum(b.money);
        Amount owed;
        for (const auto& [rid, r] : banks_.redemptions)
            if (r.bank == b.bank) owed = *owed.add(r.amount);  // each below 2^101
        const Amount required = reserveRequired(b.bank, owed);
        if (held < out || *held.sub(out) < required) { error = "the reserve would fall below parameter 62 of the deposits"; return false; }
        payments.push_back({reserveAddress(b.bank), b.signer, b.money});
        break;
    }
    case BankKind::Rate:
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank sets its rate"; return false; }
        break;
    case BankKind::Borrow: {
        // The discount window (monetary-layer.md, sketch of 2026-12-05; numbers agreed 2026-12-07). Open to a
        // frozen bank too (the founder, 2026-12-07).
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank borrows from the Fed"; return false; }
        if (!banks_.banks.at(b.bank).active) { error = "a bank borrows from the Fed once it is active"; return false; }
        if (banks_.loans.count(fedLoanId(b))) { error = "loan already made"; return false; }
        const std::uint64_t term = parameter(Param::DiscountTerm);
        Amount lendable;
        for (const auto& id : b.notes) {
            const auto it = notes_.find(id);
            if (it == notes_.end()) { error = "unknown or paid note"; return false; }
            const Note& n = it->second;
            if (n.holder != b.signer) { error = "a pledged note must be held by the borrowing address"; return false; }
            if (notePledged(banks_, id)) { error = "note already pledged"; return false; }
            if (noteOverdue(n, h)) { error = "an overdue note is not eligible"; return false; }
            if (n.schedule.back().height > h + term) { error = "a pledged note must end within parameter 68 blocks"; return false; }
            const auto own = bankRoleOf(banks_, n.issuer);
            if (own && own->first == b.bank) { error = "a bank does not pledge its own notes"; return false; }
            // Only paper another bank answers for (the founder, 2026-12-07, after review): its issuer or an
            // endorser with recourse has a role at a different bank that is active, not frozen and shares no
            // owner with the borrower. Taken at what it still owes less parameter 66.
            const Bank& borrower = banks_.banks.at(b.bank);
            auto backs = [&](const Address& who) {
                const auto at = bankRoleOf(banks_, who);
                if (!at || at->first == b.bank) return false;
                const Bank& other = banks_.banks.at(at->first);
                return bankActive(other) && !sharesOwner(other, borrower);
            };
            bool bank_backed = backs(n.issuer);
            for (const auto& r : n.recourse) bank_backed = bank_backed || backs(r);
            if (!bank_backed) { error = "a pledged note needs another bank answering for it"; return false; }
            const std::uint64_t cut = parameter(Param::HaircutBank);
            const Amount owed = noteOutstanding(n);
            lendable = *lendable.add(*owed.sub(reserveShare(owed, cut)));  // what it owes, less the haircut (rounded up)
        }
        if (lendable < b.amount) { error = "the pledged notes, less their haircuts, do not cover the amount"; return false; }
        if (b.amount < Amount::fromRaw(parameter(Param::MinFedLoan))) { error = "below the smallest Fed loan (parameter 70)"; return false; }
        Amount open;
        std::size_t open_count = 0;
        for (const auto& [lid, l] : banks_.loans)
            if (l.bank == b.bank) {
                open = *open.add(l.owed);
                ++open_count;
            }
        if (open_count >= kMaxFedLoans) { error = "a bank has at most 16 open Fed loans"; return false; }
        const Bank& bank = banks_.banks.at(b.bank);
        const auto limit = bank.fed_shares.mul(parameter(Param::DiscountLimit));
        // The new loan counts with its interest, as the open ones do (review 2026-12-07).
        const std::uint64_t rate = discountRate(banks_, parameter(Param::DiscountSpread), parameter(Param::DiscountFloor));
        const auto owed_new = b.amount.add(termInterest(b.amount, rate, term));
        const auto after = owed_new ? open.add(*owed_new) : std::nullopt;
        if (!limit || !after || *limit < *after) { error = "above the bank's Fed loan limit (parameter 69)"; return false; }
        if (mainHeld(fedFundAddress()) < b.amount) { error = "the Fed fund does not hold that much"; return false; }
        break;
    }
    case BankKind::Repay: {
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank repays the Fed"; return false; }
        const auto it = banks_.loans.find(b.loan);
        if (it == banks_.loans.end() || it->second.bank != b.bank) { error = "unknown or repaid loan"; return false; }
        if (*moneySum(b.money) != it->second.owed) { error = "a repayment pays exactly what is owed"; return false; }
        payments.push_back({b.signer, fedFundAddress(), b.money});
        break;
    }
    case BankKind::FxTrade: {
        // The FX desk (monetary-layer.md, "FX details"; built 2026-12-07).
        const auto it = banks_.banks.find(b.bank);
        if (it == banks_.banks.end()) { error = "unknown bank"; return false; }
        if (!bankActive(it->second)) { error = "the bank's FX desk is closed: not active, or frozen"; return false; }
        const bool sells = b.side == kFxCustomerSells;
        const Address& customer = sells ? b.payee : b.signer;
        if (sells && !isOperations(b.bank, b.signer)) { error = "only an operations address of the bank pays for currency"; return false; }
        if (const auto at = bankRoleOf(banks_, customer); at && at->first == b.bank) { error = "a bank does not trade with itself"; return false; }
        if (sells) {
            if (!fxWithinLimit(b.bank, b.currency, true, b.other_amount, error)) return false;
            payments.push_back({b.signer, b.payee, b.money});
        } else {
            if (banks_.fx_locks.count(fxTradeId(b))) { error = "trade already made"; return false; }
            if (*moneySum(b.money) < Amount::fromRaw(parameter(Param::FxMinSample))) { error = "a locked FX trade is at least parameter 74"; return false; }
            if (const auto o = banks_.fx_open.find(b.bank); o != banks_.fx_open.end() && o->second >= kMaxFxLocks) {
                error = "the bank has the most open FX trades allowed (256)";
                return false;
            }
            if (const auto o = banks_.fx_open_by.find({b.bank, b.signer}); o != banks_.fx_open_by.end() && o->second >= kMaxFxLocksPerCustomer) {
                error = "a customer has at most 4 open FX trades at a bank";
                return false;
            }
            payments.push_back({b.signer, fxEscrowAddress(), b.money});
        }
        break;
    }
    case BankKind::FxFill: {
        const auto it = banks_.fx_locks.find(b.trade);
        if (it == banks_.fx_locks.end() || it->second.bank != b.bank) { error = "unknown or closed FX trade"; return false; }
        if (!isOperations(b.bank, b.signer)) { error = "only an operations address of the bank fills an FX trade"; return false; }
        const FxLock& l = it->second;
        if (b.other_tx == Hash256{}) {  // a refund: the customer's primes go back (any time)
            // Undoing a fill raises the position again: checked against the limit unless the customer
            // disputed it (review 2026-12-07; a disputed trade can always be refunded).
            if (l.filled_at != 0 && !l.disputed && !fxWithinLimit(b.bank, l.currency, true, l.other_amount, error)) return false;
            payments.push_back({fxEscrowAddress(), l.customer, l.money});
            break;
        }
        if (l.filled_at != 0) { error = "already filled"; return false; }
        if (h > l.deadline) { error = "past the fill deadline (parameter 72)"; return false; }
        if (!fxWithinLimit(b.bank, l.currency, false, l.other_amount, error)) return false;
        break;
    }
    case BankKind::FxDispute: {
        const auto bank = banks_.banks.find(b.bank);
        if (bank == banks_.banks.end()) { error = "unknown bank"; return false; }
        if (b.trade == Hash256{}) {
            if (const auto at = bankRoleOf(banks_, b.signer); at && at->first == b.bank) { error = "a bank does not dispute with itself"; return false; }
            break;
        }
        const auto it = banks_.fx_locks.find(b.trade);
        if (it == banks_.fx_locks.end() || it->second.bank != b.bank) { error = "unknown or closed FX trade"; return false; }
        const FxLock& l = it->second;
        if (l.customer != b.signer) { error = "only the trade's customer disputes it"; return false; }
        if (l.filled_at == 0) { error = "not filled: the primes go back to the customer at the deadline"; return false; }
        if (l.disputed) { error = "already disputed"; return false; }
        if (h > l.due) { error = "past the dispute window (parameter 73)"; return false; }
        break;
    }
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
        // Fed shares (parameter 63, agreed 2026-12-01: 6% subscribed, half paid in): the paid-in half moves
        // from the first operations address to the Fed fund now.
        Amount capital;
        for (const auto& [o, x] : bank.owners) capital = *capital.add(x);
        const Amount paid_in = reserveShare(capital, parameter(Param::FedSubscription) / 2);
        Address operations;
        for (const auto& r : b.roles)
            if (r.role == BankRole::Operations) { operations = r.address; break; }
        std::vector<AssetId> main_assets;
        for (const auto& x : ledger_.movedAssets())
            if (x.isMain()) main_assets.push_back(x);
        bank.fed_shares = moveMain(operations, fedFundAddress(), paid_in, main_assets, item);  // it holds the capital
        banks_.banks.emplace(bank_id, std::move(bank));
        break;
    }
    case BankKind::Borrow: {
        const std::uint64_t term = parameter(Param::DiscountTerm);
        const std::uint64_t rate = discountRate(banks_, parameter(Param::DiscountSpread), parameter(Param::DiscountFloor));
        const auto owed = b.amount.add(termInterest(b.amount, rate, term));
        banks_.loans.emplace(fedLoanId(b), FedLoan{b.bank, b.signer, owed ? *owed : Amount::max(), h + term, b.notes});
        std::vector<AssetId> main_assets;
        for (const auto& x : ledger_.movedAssets())
            if (x.isMain()) main_assets.push_back(x);
        moveMain(fedFundAddress(), b.signer, b.amount, main_assets, item);  // checked: the fund holds it
        break;
    }
    case BankKind::Repay:
        banks_.loans.erase(b.loan);
        unfreezeIfClear(b.bank);
        break;
    case BankKind::Redeem: {
        Bank& bank = banks_.banks.at(b.bank);
        auto d = bank.deposits.find(b.signer);
        d->second = *d->second.sub(b.amount);
        if (d->second == Amount{}) bank.deposits.erase(d);
        if (auto f = bank.fresh.find(b.signer); f != bank.fresh.end()) {  // a redemption takes fresh deposits first
            if (!(b.amount < f->second)) bank.fresh.erase(f);
            else f->second = *f->second.sub(b.amount);
        }
        banks_.redemptions.emplace(redemptionId(b), Redemption{b.bank, b.signer, b.payee, b.amount, h + parameter(Param::RedeemDeadline)});
        break;
    }
    case BankKind::Settle:
        banks_.redemptions.erase(b.redemption);
        unfreezeIfClear(b.bank);
        break;
    case BankKind::Reserve: {
        reserve_moved_.insert(b.bank);  // the deadline step retries this bank's overdue redemptions now
        Bank& bank = banks_.banks.at(b.bank);
        if (bank.reserve_short) {  // filled by hand: deposits are taken again at once
            Amount owed;
            for (const auto& [rid, r] : banks_.redemptions)
                if (r.bank == b.bank) owed = *owed.add(r.amount);
            if (!(reserveHeld(b.bank) < reserveRequired(b.bank, owed))) bank.reserve_short = false;
        }
        break;
    }
    case BankKind::Release:
        break;
    case BankKind::FxTrade: {
        Bank& bank = banks_.banks.at(b.bank);
        if (b.side == kFxCustomerSells) {  // the bank bought the currency and paid: it is long
            FxPosition& p = bank.fx[b.currency];
            p.bought = *p.bought.add(b.other_amount);  // checked in fxWithinLimit
            fxSample(b.bank, b.payee, b.currency, *moneySum(b.money), b.other_amount);
        } else {
            const Hash256 id = fxTradeId(b);
            FxLock l{b.bank, b.signer, b.currency, b.other_amount, b.money, b.quote, h + static_cast<std::uint64_t>(parameter(Param::FxDeadline)),
                     0, Hash256{}, false, 0};
            l.due = l.deadline;
            addFxLock(banks_, id, std::move(l));
        }
        break;
    }
    case BankKind::FxFill: {
        FxLock& l = banks_.fx_locks.at(b.trade);
        Bank& bank = banks_.banks.at(b.bank);
        if (b.other_tx == Hash256{}) {  // refunded: a fill already counted is undone
            if (l.filled_at != 0) {
                FxPosition& p = bank.fx[l.currency];
                p.sold = *p.sold.sub(l.other_amount);
            }
            eraseFxLock(banks_, b.trade);
            break;
        }
        FxPosition& p = bank.fx[l.currency];
        p.sold = *p.sold.add(l.other_amount);  // checked in fxWithinLimit
        l.filled_at = h;
        l.other_tx = b.other_tx;
        setFxDue(banks_, b.trade, h + static_cast<std::uint64_t>(parameter(Param::FxDisputeWindow)), false);
        break;  // its price counts once it settles (fxStep), not now (review 2026-12-07)
    }
    case BankKind::FxDispute: {
        Bank& bank = banks_.banks.at(b.bank);
        if (b.trade == Hash256{}) {
            ++bank.fx_claims;  // unverified: anyone can post one
            break;
        }
        ++bank.fx_disputes;
        const FxLock& l = banks_.fx_locks.at(b.trade);
        setFxDue(banks_, b.trade, l.due, true);  // held until the bank refunds; who settles disputes is decided later
        break;
    }
    case BankKind::Rate: {
        // A rise (or the same rate) applies at once and drops an announced cut; a cut applies at the first
        // period boundary at least parameter 61 blocks away, and replaces an earlier announcement.
        Bank& bank = banks_.banks.at(b.bank);
        if (b.rate >= bank.rate) {
            bank.rate = b.rate;
            bank.next_rate = 0;
            bank.next_rate_at = 0;
        } else {
            const std::uint64_t at = h + parameter(Param::RateNotice);
            bank.next_rate = b.rate;
            bank.next_rate_at = (at + kBankPeriod - 1) / kBankPeriod * kBankPeriod;
        }
        break;
    }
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
        if (!bankActive(bank)) {
            error = bank.frozen ? "the bank is frozen: it takes no deposits" : "the bank is not active yet (parameter 84)";
            return false;
        }
        if (bank.reserve_short) { error = "the bank's reserve is below parameter 62: it takes no deposits until it is filled"; return false; }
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
        Bank& bank = banks_.banks.at(role->first);
        auto& slot = bank.deposits[t.sender];
        slot = *slot.add(out.amount);  // bounded by the primes that exist
        auto& fresh = bank.fresh[t.sender];
        fresh = *fresh.add(out.amount);  // earns interest from the next full period
        finance_root_cache_.reset();
        // The reserve is automatic (the founder, 2026-12-07): rho of the deposit, at the value in force,
        // goes from the deposit address straight to the reserve account.
        const Amount share = reserveShare(out.amount, parameter(Param::ReserveRatio));
        if (share == Amount{}) continue;
        const AssetId x = AssetId::main(out.asset);
        const Address reserve = reserveAddress(role->first);
        const Hash256 item = sha3(encode(t));
        if (policy_.report_changes) {
            noteChange(BalanceChange::Kind::Sent, out.receiver, x, true, share, item);
            noteChange(BalanceChange::Kind::Received, reserve, x, false, share, item);
        }
        const SpendRefusal r = ledger_.spend(out.receiver, {{x, share}}, {{x, reserve, share}}, x, Amount{}, height_ + 1);
        if (r != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a reserve share: ") + refusalText(r));
        refreshAsset(x);
    }
}

Amount Engine::mainHeld(const Address& a) const {
    Amount total;
    for (const auto& x : ledger_.movedAssets())
        if (x.isMain()) total = *total.add(ledger_.owned(x, a));  // bounded by the primes that exist
    return total;
}

Amount Engine::mainHeld(const Address& a, const std::vector<AssetId>& main_assets) const {
    Amount total;
    for (const auto& x : main_assets) total = *total.add(ledger_.owned(x, a));
    return total;
}

Amount Engine::reserveHeld(const Hash256& bank) const { return mainHeld(reserveAddress(bank)); }

Amount Engine::reserveRequired(const Hash256& bank, const Amount& owed_redemptions) const {
    const auto base = bankDeposits(banks_.banks.at(bank)).add(owed_redemptions);
    return reserveShare(base ? *base : Amount::max(), parameter(Param::ReserveRatio));
}

Amount Engine::moveMain(const Address& from, const Address& to, const Amount& amount, const std::vector<AssetId>& assets,
                        const Hash256& item) {
    std::vector<std::pair<AssetId, Amount>> debits;
    std::vector<AssetLedger::Credit> credits;
    Amount left = amount;
    for (const auto& x : assets) {
        if (left == Amount{}) break;
        const Amount have = ledger_.owned(x, from);
        if (have == Amount{}) continue;
        const Amount take = have < left ? have : left;
        debits.emplace_back(x, take);
        credits.push_back({x, to, take});
        left = *left.sub(take);
    }
    if (credits.empty()) return Amount{};
    if (policy_.report_changes)
        for (const auto& c : credits) {
            noteChange(BalanceChange::Kind::Sent, from, c.asset, true, c.amount, item);
            noteChange(BalanceChange::Kind::Received, c.receiver, c.asset, false, c.amount, item);
        }
    const SpendRefusal refused = ledger_.spend(from, debits, credits, debits.front().first, Amount{}, height_ + 1);
    if (refused != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a protocol move: ") + refusalText(refused));
    for (const auto& [x, a] : debits) refreshAsset(x);
    return *amount.sub(left);
}

// A frozen bank unfreezes once none of its redemptions is past its deadline (the founder, 2026-12-07; a
// Fed board vote can unfreeze it too, once the board exists).
void Engine::unfreezeIfClear(const Hash256& id) {
    Bank& bank = banks_.banks.at(id);
    if (!bank.frozen) return;
    const std::uint64_t h = height_ + 1;
    for (const auto& [rid, r] : banks_.redemptions)
        if (r.bank == id && r.due < h) return;
    for (const auto& [lid, l] : banks_.loans)
        if (l.bank == id && l.due < h) return;
    bank.frozen = false;
    bank.frozen_at = 0;
    finance_root_cache_.reset();
}

// The deadline step, once per main block after its transactions: a redemption past its deadline
// freezes its bank and is paid from the bank's reserve account, then from its operations addresses (its
// own capital: owners lose before customers), oldest deadline first, as far as they reach; what they do
// not reach stays owed (paid as they refill, or by the bank). A bank with nothing left overdue unfreezes.
void Engine::settleOverdueRedemptions() {
    if (banks_.redemptions.empty()) {
        reserve_moved_.clear();
        return;
    }
    const std::uint64_t h = height_ + 1;
    std::vector<std::pair<std::uint64_t, Hash256>> overdue;
    // A redemption is tried in the first block after its deadline, whenever its bank moves primes into its
    // reserve, and every kBankPeriod blocks (gifts sent to the reserve by transfer, the operations
    // addresses refilled), so an unpaid one costs nothing in the blocks between (review 2026-12-06).
    for (const auto& [id, r] : banks_.redemptions)
        if (r.due < h && (r.due + 1 == h || reserve_moved_.count(r.bank) || (h - r.due - 1) % kBankPeriod == 0))
            overdue.emplace_back(r.due, id);
    reserve_moved_.clear();
    if (overdue.empty()) return;
    std::sort(overdue.begin(), overdue.end());
    finance_root_cache_.reset();
    std::vector<AssetId> main_assets;
    for (const auto& x : ledger_.movedAssets())
        if (x.isMain()) main_assets.push_back(x);
    std::set<Hash256> touched_banks;
    for (const auto& [due, id] : overdue) {
        Redemption& r = banks_.redemptions.at(id);
        Bank& bank = banks_.banks.at(r.bank);
        touched_banks.insert(r.bank);
        if (!bank.frozen) {
            bank.frozen = true;
            bank.frozen_at = h;
        }
        std::vector<Address> sources{reserveAddress(r.bank)};
        for (const auto& role : bank.roles)
            if (role.role == BankRole::Operations) sources.push_back(role.address);
        Amount left = r.amount;
        for (const Address& from : sources) {
            if (left == Amount{}) break;
            left = *left.sub(moveMain(from, r.payee, left, main_assets, id));
        }
        if (left == Amount{}) banks_.redemptions.erase(id);
        else r.amount = left;
    }
    for (const auto& id : touched_banks) unfreezeIfClear(id);
}

// A Fed loan not repaid by its deadline: in the first block after it, the pledged notes still open pass
// to the Fed fund (their payments flow to it), what they still owe counts against the loan, and the bank
// is frozen while anything stays owed (monetary-layer.md, "The discount window", step 4).
void Engine::defaultFedLoans() {
    const std::uint64_t h = height_ + 1;
    std::vector<Hash256> due_now;
    for (const auto& [id, l] : banks_.loans)
        if (l.due + 1 == h) due_now.push_back(id);
    if (due_now.empty()) return;
    finance_root_cache_.reset();
    const Address fund = fedFundAddress();
    for (const auto& id : due_now) {
        FedLoan& l = banks_.loans.at(id);
        Amount covered;
        for (const auto& nid : l.notes) {
            const auto it = notes_.find(nid);
            if (it == notes_.end()) continue;  // paid off meanwhile: its payments went to the bank
            it->second.holder = fund;
            covered = *covered.add(noteOutstanding(it->second));
        }
        l.notes.clear();
        Bank& bank = banks_.banks.at(l.bank);
        if (!bank.frozen) {
            bank.frozen = true;
            bank.frozen_at = h;
        }
        const Hash256 bank_id = l.bank;
        if (!(covered < l.owed)) banks_.loans.erase(id);
        else l.owed = *l.owed.sub(covered);
        unfreezeIfClear(bank_id);
    }
}

// Part 2, once per main block after the deadline step:
// - activation: at registered + parameter 84 (then every kBankPeriod blocks until they pass) the chain
//   checks that the bank's operations addresses still hold parameter 83 and that no founder has a role at
//   a frozen bank (the founder, 2026-12-07: no board veto; the waiting period is notice plus these checks);
// - at every kBankPeriod boundary: interest on each customer's deposits held for the whole period (not
//   the fresh ones) at the bank's rate, then an announced cut that is due applies.
// The step runs at the end of block h for what holds from block h + 1, so a bank whose waiting ends at
// block R + p84 takes deposits from that block on, as in part 1.
void Engine::bankStep() {
    if (banks_.banks.empty()) return;
    const std::uint64_t h = height_ + 1;
    defaultFedLoans();
    const std::uint64_t waiting = parameter(Param::BankWaiting);
    const Amount min_capital = Amount::fromRaw(parameter(Param::BankMinCapital));
    const bool boundary = h % kBankPeriod == 0;
    std::optional<std::set<Address>> frozen_roles;  // built once, if a bank is checked
    std::map<Hash256, Amount> owed;                 // unpaid redemptions per bank, at a boundary
    std::vector<AssetId> main_assets;
    if (boundary) {
        for (const auto& [rid, r] : banks_.redemptions) owed[r.bank] = *owed[r.bank].add(r.amount);
        for (const auto& x : ledger_.movedAssets())
            if (x.isMain()) main_assets.push_back(x);
    }
    for (auto& [id, bank] : banks_.banks) {
        // The first block it may take deposits in: after the founding, and parameter 84 on.
        const std::uint64_t start = bank.registered + std::max<std::uint64_t>(waiting, 1);
        // Checked at most kActivationTries times (review 2026-12-07: banks that never pass must not cost every
        // block forever); after that the founders found again.
        if (!bank.active && h + 1 >= start && (h + 1 - start) % kBankPeriod == 0 && (h + 1 - start) / kBankPeriod < kActivationTries) {
            if (!frozen_roles) {
                frozen_roles.emplace();
                for (const auto& [other_id, other] : banks_.banks)
                    if (other.frozen)
                        for (const auto& r : other.roles) frozen_roles->insert(r.address);
            }
            Amount capital;
            for (const auto& role : bank.roles)
                if (role.role == BankRole::Operations) capital = *capital.add(mainHeld(role.address));
            capital = *capital.add(bank.fed_shares);  // paid in to the Fed at founding
            bool clean = !(capital < min_capital);
            for (const auto& [owner, share] : bank.owners)
                if (frozen_roles->count(owner)) clean = false;
            if (clean) {
                bank.active = true;
                finance_root_cache_.reset();
            }
        }
        if (!boundary) continue;
        if (bank.rate != 0 && !bank.deposits.empty()) {
            for (auto& [customer, balance] : bank.deposits) {
                const auto f = bank.fresh.find(customer);
                const Amount held = f == bank.fresh.end() ? balance : *balance.sub(f->second);
                const Amount interest = bankInterest(held, bank.rate);
                const auto grown = balance.add(interest);
                if (interest != Amount{} && grown && !(kMaxDeposit < *grown)) balance = *grown;  // capped: no wrap
            }
            finance_root_cache_.reset();
        }
        if (!bank.fresh.empty()) {
            bank.fresh.clear();
            finance_root_cache_.reset();
        }
        if (bank.next_rate_at != 0 && h >= bank.next_rate_at) {
            bank.rate = bank.next_rate;
            bank.next_rate = 0;
            bank.next_rate_at = 0;
            finance_root_cache_.reset();
        }
        // The reserve top-up (the founder, 2026-12-07): after interest, and for a rise of rho, the chain
        // moves what is missing from the operations addresses; if they cannot fill it, no new deposits
        // until the reserve is back at rho (not a freeze).
        if (!bank.active) continue;
        const auto o = owed.find(id);
        const Amount required = reserveRequired(id, o == owed.end() ? Amount{} : o->second);
        Amount held = mainHeld(reserveAddress(id), main_assets);  // the list built once for this boundary
        if (held < required) {
            const Address reserve = reserveAddress(id);
            for (const auto& role : bank.roles) {
                if (role.role != BankRole::Operations || !(held < required)) continue;
                held = *held.add(moveMain(role.address, reserve, *required.sub(held), main_assets, id));
            }
        }
        const bool short_now = held < required;
        if (short_now != bank.reserve_short) {
            bank.reserve_short = short_now;
            finance_root_cache_.reset();
        }
    }
}

}  // namespace primechain::next

namespace primechain::next {

namespace {
// x * price / 10^decimals, or none if the result reaches 2^100 (both below 2^100; 10^decimals below 2^27).
std::optional<Amount> fxValue(const Amount& x, const Amount& price, std::uint64_t decimals) {
    u128 d = 1;
    for (std::uint64_t i = 0; i < decimals; ++i) d *= 10;
    const u128 q = x.raw() / d, r = x.raw() % d, p = price.raw();
    if (q != 0 && p > (~u128{0} >> 1) / q) return std::nullopt;
    const u128 v = q * p + r * p / d;
    if (v >> 100) return std::nullopt;
    return Amount::fromRaw(v);
}

Amount fxNet(const FxPosition& p, bool& is_long) {
    is_long = !(p.bought < p.sold);
    return is_long ? *p.bought.sub(p.sold) : *p.sold.sub(p.bought);
}
}  // namespace

bool Engine::fxWithinLimit(const Hash256& id, std::uint64_t currency, bool bank_buys, const Amount& amount, std::string& error) const {
    const Bank& bank = banks_.banks.at(id);
    std::map<std::uint64_t, FxPosition> fx = bank.fx;
    const FxPosition before = fx[currency];
    FxPosition& after = fx[currency];
    Amount& side = bank_buys ? after.bought : after.sold;
    const auto sum = side.add(amount);
    if (!sum || (sum->raw() >> 100)) { error = "FX position overflow"; return false; }
    side = *sum;
    bool was_long = true, is_long = true;
    const Amount old_net = fxNet(before, was_long), new_net = fxNet(after, is_long);
    if (!(old_net < new_net) && (new_net == Amount{} || was_long == is_long)) return true;  // it reduces the position
    Amount longs, shorts;
    for (const auto& [c, p] : fx) {
        bool lg = true;
        const Amount net = fxNet(p, lg);
        if (net == Amount{}) continue;
        const auto price = fxPrice(banks_, c);
        if (!price) {  // no priced trade yet: limited by amount (parameters 75 and 76)
            const u128 cap = parameter(c == kFxBtc ? Param::FxCapBtc : Param::FxCapUsdt);
            if (cap < net.raw()) {
                error = std::string("above the open ") + fxCurrencyName(c) + " position allowed before it has a price (parameter " +
                        (c == kFxBtc ? "75" : "76") + ")";
                return false;
            }
            continue;
        }
        const auto value = fxValue(net, *price, fxDecimals(c));
        const auto total = value ? (lg ? longs : shorts).add(*value) : std::nullopt;
        if (!total) { error = "the bank's net open currency position would pass parameter 71 of its capital"; return false; }
        (lg ? longs : shorts) = *total;
    }
    const Amount open = longs < shorts ? shorts : longs;
    const u128 capital = bankCapital(bank).raw(), bp = parameter(Param::FxPositionLimit);
    const Amount limit = Amount::fromRaw(capital / 10000 * bp + capital % 10000 * bp / 10000);
    if (limit < open) { error = "the bank's net open currency position would pass parameter 71 of its capital"; return false; }
    return true;
}

// A settled trade of at least parameter 74 between a bank and a customer who is not a bank of the same
// owners is a price sample: primes per whole coin. The valuation price is the median of the latest 16.
// Against manipulation (the founder, 2026-12-07, after review): a bank holds at most 2 of the 16 (its
// newest replaces its oldest), and once there is a price a sample must be within half to double it.
void Engine::fxSample(const Hash256& bank, const Address& customer, std::uint64_t currency, const Amount& primes, const Amount& other) {
    if (primes < Amount::fromRaw(parameter(Param::FxMinSample)) || other == Amount{}) return;
    if (const auto at = bankRoleOf(banks_, customer); at && sharesOwner(banks_.banks.at(at->first), banks_.banks.at(bank))) return;
    u128 scale = 1;
    for (std::uint64_t i = 0; i < fxDecimals(currency); ++i) scale *= 10;
    const u128 price = primes.raw() * scale / other.raw();  // primes below 2^101, scale below 2^27
    if (price == 0 || (price >> 100)) return;
    if (const auto median = fxPrice(banks_, currency)) {
        const u128 m = median->raw();
        if (price < m / 2 || price > 2 * m) return;
    }
    auto& v = banks_.fx_prices[currency];
    std::size_t mine = 0;
    for (const auto& x : v) mine += x.bank == bank;
    if (mine >= kFxSamplesPerBank)
        for (auto it = v.begin(); it != v.end(); ++it)
            if (it->bank == bank) {
                v.erase(it);
                break;
            }
    v.push_back(FxSample{bank, Amount::fromRaw(price)});
    if (v.size() > kFxPriceSamples) v.erase(v.begin());
    finance_root_cache_.reset();
}

// Once per main block: a locked trade not filled by its deadline goes back to the customer; a filled one
// goes to the bank's first operations address once its dispute window ends undisputed.
void Engine::fxStep() {
    const std::uint64_t h = height_ + 1;
    while (!banks_.fx_due.empty() && banks_.fx_due.begin()->first < h) {
        const Hash256 id = banks_.fx_due.begin()->second;
        const FxLock l = banks_.fx_locks.at(id);
        eraseFxLock(banks_, id);
        finance_root_cache_.reset();
        Address to = l.customer;
        if (l.filled_at != 0) {  // settled: the primes go to the bank and the price counts
            for (const auto& r : banks_.banks.at(l.bank).roles)
                if (r.role == BankRole::Operations) { to = r.address; break; }
            fxSample(l.bank, l.customer, l.currency, *moneySum(l.money), l.other_amount);
        }
        const Address from = fxEscrowAddress();
        std::vector<std::pair<AssetId, Amount>> debits;
        std::vector<AssetLedger::Credit> credits;
        for (const auto& m : l.money) {
            debits.emplace_back(AssetId::main(m.asset), m.amount);
            credits.push_back({AssetId::main(m.asset), to, m.amount});
            if (policy_.report_changes) {
                noteChange(BalanceChange::Kind::Sent, from, AssetId::main(m.asset), true, m.amount, id);
                noteChange(BalanceChange::Kind::Received, to, AssetId::main(m.asset), false, m.amount, id);
            }
        }
        const SpendRefusal refused = ledger_.spend(from, debits, credits, debits.front().first, Amount{}, h);
        if (refused != SpendRefusal::None) throw std::logic_error(std::string("ledger refused an FX release: ") + refusalText(refused));
        for (const auto& [x, a] : debits) refreshAsset(x);
    }
}

}  // namespace primechain::next
