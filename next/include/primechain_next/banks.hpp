#pragma once
// M3 banks, part 1: the banks in the state (monetary-layer.md, "Onboarding a bank", "Deposits are notes";
// the transaction is BankTx in model.hpp).
//
// A bank: its name, the block it was registered in, its owners (declared shares, paid in beforehand, in micro-units),
// its charter (the agreed defaults), its role addresses, whether it is frozen, and its customers' sight
// deposits ("deposit at bank X": a balance per customer, not transferable, kept here rather than in the
// asset ledger). Its primes are ordinary balances of its role addresses; its reserve account is the
// keyless address reserveAddress(id), which only the chain pays out of.
//
// Active (may take deposits) once the chain's checks pass at registered + parameter 84 (retried every
// kBankPeriod blocks), unless frozen. A redemption unpaid after parameter 50 blocks freezes the bank and is
// paid from the reserve account, then from its operations addresses, as far as they reach; the bank
// unfreezes once nothing is overdue. Every kBankPeriod blocks the chain credits interest on deposits.
//
// The table is committed by finance_root together with the notes (banks.cpp: financeRoot).
#include "primechain_next/notes.hpp"

#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace primechain::next {

// The charter (agreed 2026-12-01): voting by shares always; these are the defaults every part-1 bank gets.
struct Charter {
    std::uint32_t pass_bp{5001};   // more than half of the shares
    std::uint32_t close_bp{6667};  // two thirds to close the bank
    bool new_members{true};        // at book value per share
    bool leaving{true};            // with notice, if minimum capital and ratios still hold
    bool transferable{false};      // shares change hands only by joining and leaving
    bool operator==(const Charter&) const = default;
};

// A currency position, in the currency's smallest unit: net = bought - sold (long if positive).
struct FxPosition {
    Amount bought;
    Amount sold;
    bool operator==(const FxPosition&) const = default;
};

struct Bank {
    std::string name;
    std::uint64_t registered{0};                       // the main block of BANK_FOUND
    std::vector<std::pair<Address, Amount>> owners;    // founder, declared share, in founding order
    Charter charter;
    std::vector<BankRoleAddress> roles;                // in founding order
    bool frozen{false};
    std::uint64_t frozen_at{0};
    std::map<Address, Amount> deposits;                // customer -> sight deposits (micro-units)
    // Part 2.
    bool active{false};                                // the activation checks passed (it may take deposits unless frozen)
    std::uint64_t rate{0};                             // yearly rate on sight deposits, basis points
    std::uint64_t next_rate{0};                        // an announced cut ...
    std::uint64_t next_rate_at{0};                     // ... applying at this block (a multiple of kBankPeriod); 0: none
    std::map<Address, Amount> fresh;                   // deposits added since the last interest credit (earn from the next)
    bool reserve_short{false};                         // the reserve is below rho and the operations addresses could not fill it
    Amount fed_shares;                                 // paid in to the Fed fund at founding (half the subscription)
    std::map<std::uint64_t, FxPosition> fx;            // the FX desk: per currency, what it bought and sold
    std::uint64_t fx_disputes{0};                      // disputes of its filled FX trades (public; recorded only)
    std::uint64_t fx_claims{0};                        // disputes with no locked trade: unverified claims (anyone can post one)
    // The bank's service (reference-bank.md, 2026-12-17): where its bank protocol answers, and the key that signs
    // the answers. Set by a Service transaction of an operations address; empty: none.
    std::string endpoint;
    Bytes service_key;
    bool operator==(const Bank&) const = default;
};

struct Redemption {
    Hash256 bank{};
    Address customer;
    Address payee;
    Amount amount;         // still to pay
    std::uint64_t due{0};  // the last block in which the bank may pay it
    bool operator==(const Redemption&) const = default;
};

// A discount-window loan from the Fed fund (monetary-layer.md, "The discount window").
// A customer's primes locked by an FX trade in which they buy the currency (monetary-layer.md, "FX details").
struct FxLock {
    Hash256 bank{};
    Address customer;
    std::uint64_t currency{0};
    Amount other_amount;            // what the bank owes on the other chain
    std::vector<NoteMoney> money;   // the primes locked (at fxEscrowAddress())
    Hash256 quote{};
    std::uint64_t deadline{0};      // the last block for the bank's fill (parameter 72)
    std::uint64_t filled_at{0};     // the fill's block; 0: not filled
    Hash256 other_tx{};             // the bank's payment, from the fill
    bool disputed{false};           // held until the bank refunds (who settles disputes is decided later)
    std::uint64_t due{0};           // the last block of its stage: the fill deadline, or the end of the dispute window
    bool operator==(const FxLock&) const = default;
};

// A valuation sample: a settled trade's price, primes per whole coin, and the bank that traded.
struct FxSample {
    Hash256 bank{};
    Amount price;
    bool operator==(const FxSample&) const = default;
};

struct FedLoan {
    Hash256 bank{};
    Address borrower;               // the operations address that borrowed (and repays)
    Amount principal;               // what is left of the amount lent
    Amount interest;                // unpaid interest up to `since`
    std::uint64_t rate{0};          // yearly, basis points, fixed at borrowing
    std::uint64_t since{0};         // interest on the principal runs from this block
    std::uint64_t least{0};         // and at least to this one (parameter 77)
    std::uint64_t due{0};           // the last block in which it may be repaid
    std::vector<Hash256> notes;     // pledged: they pass to fedLoanAddress if the loan is not repaid
    bool operator==(const FedLoan&) const = default;
};

constexpr std::size_t kInterbankSamples = 16;
constexpr std::size_t kMaxFedLoans = 16;                       // open Fed loans per bank, at most (bounds the per-block work)
constexpr std::size_t kFxPriceSamples = 16;                    // the FX valuation price: the median of the latest 16 trades
constexpr std::size_t kMaxFxLocks = 256;                       // open locked FX trades per bank, at most
constexpr std::size_t kMaxFxLocksPerCustomer = 4;              // ... and per customer at one bank
constexpr std::size_t kFxSamplesPerBank = 2;                   // a bank's trades among the 16 samples, at most

struct BankTable {
    std::map<Hash256, Bank> banks;
    std::map<Hash256, Redemption> redemptions;  // pending, by redemption ID
    std::map<Hash256, FedLoan> loans;           // open Fed loans, by loan ID
    std::vector<std::uint64_t> interbank;       // yearly rates (basis points) of the latest priced bank-to-bank notes
    std::map<Hash256, FxLock> fx_locks;         // open locked FX trades, by trade ID
    std::map<std::uint64_t, std::vector<FxSample>> fx_prices;  // per currency, the latest settled trades, oldest first
    // Derived from fx_locks (not encoded): (last block of its stage, trade ID) of the undisputed ones, and
    // the open locks per bank and per (bank, customer).
    std::set<std::pair<std::uint64_t, Hash256>> fx_due;
    std::map<Hash256, std::size_t> fx_open;
    std::map<std::pair<Hash256, Address>, std::size_t> fx_open_by;
    bool empty() const {
        return banks.empty() && redemptions.empty() && loans.empty() && interbank.empty() && fx_locks.empty() && fx_prices.empty();
    }
    bool operator==(const BankTable&) const = default;
};

// The bank an address has a role at, if any (a linear scan: part 1 has few banks).
std::optional<std::pair<Hash256, BankRole>> bankRoleOf(const BankTable& t, const Address& a);
constexpr std::uint64_t kBankPeriod = 100;          // blocks between interest credits and between retries
constexpr std::uint64_t kBlocksPerYear = 4204800;   // a block every ~7.5 s
constexpr std::uint64_t kActivationTries = 10;      // activation checks, at most (then the founders found again)
inline const Amount kMaxDeposit = Amount::fromRaw(u128(1) << 100);  // interest stops crediting a customer above this
bool bankActive(const Bank& b);                     // may take deposits (also needs !reserve_short)
// rho (basis points) of `amount`, rounded up, without wrapping.
Amount reserveShare(const Amount& amount, std::uint64_t rho);
// Interest for one period on `balance` at `rate` basis points a year, rounded down.
Amount bankInterest(const Amount& balance, std::uint64_t rate);
// Simple interest on `amount` at `rate` basis points a year for `blocks` blocks, rounded down, without wrapping.
Amount termInterest(const Amount& amount, std::uint64_t rate, std::uint64_t blocks);
// What a Fed loan owes in block `height`: principal and interest for the blocks used (rules of 2026-12-17).
Amount fedLoanOwed(const FedLoan& l, std::uint64_t height);
// A payment of `paid` (at most what is owed) in block `height`: interest first, then principal.
void fedLoanPay(FedLoan& l, const Amount& paid, std::uint64_t height);
// The interbank rate: the median of the samples (0 without any). The discount rate: that plus the spread,
// at least the floor and at most four times the floor (basis points a year).
// One interbank sample (bank drill 2026-12-15, fix 3): the yearly rate in basis points implied by a note
// that pays `total` over `term` blocks for `price` now; the gain in parts per million, annualized before
// rounding, capped at 1,000%. price > 0, term > 0.
std::uint64_t interbankSample(const Amount& total, const Amount& price, std::uint64_t term);
std::uint64_t interbankRate(const BankTable& t);
std::uint64_t discountRate(const BankTable& t, std::uint64_t spread, std::uint64_t floor);
bool sharesOwner(const Bank& x, const Bank& y);  // a founder of both
std::optional<Amount> fxPrice(const BankTable& t, std::uint64_t currency);  // the median sample; none without trades
Amount bankCapital(const Bank& b);  // the founders' declared shares together
void addFxLock(BankTable& t, const Hash256& id, FxLock lock);  // with the derived indexes
void eraseFxLock(BankTable& t, const Hash256& id);
void setFxDue(BankTable& t, const Hash256& id, std::uint64_t due, bool disputed);
bool notePledged(const BankTable& t, const Hash256& note);
Amount bankDeposits(const Bank& b);  // its customers' sight deposits together
// Who co-signs a BANK_FOUND besides its signer: every founder and role address, once, in address order.
std::vector<Address> bankFoundCosigners(const BankTx& found);

void encode(Writer& w, const BankTable& t);
bool decode(Reader& r, BankTable& t, std::size_t max_text);
Hash256 banksRoot(const BankTable& t);  // zero when empty
// finance_root: zero when there are neither notes nor banks; the notes' root alone while there are no banks.
Hash256 financeRoot(const NoteTable& notes, const BankTable& banks);

}  // namespace primechain::next
