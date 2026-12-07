#pragma once
// M3 banks, part 1: the banks in the state (monetary-layer.md, "Onboarding a bank", "Deposits are notes";
// the transaction is BankTx in model.hpp).
//
// A bank: its name, the block it was registered in, its owners (shares = contributions, in micro-units),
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

struct Bank {
    std::string name;
    std::uint64_t registered{0};                       // the main block of BANK_FOUND
    std::vector<std::pair<Address, Amount>> owners;    // founder, shares (= contribution), in founding order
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

struct BankTable {
    std::map<Hash256, Bank> banks;
    std::map<Hash256, Redemption> redemptions;  // pending, by redemption ID
    bool empty() const { return banks.empty() && redemptions.empty(); }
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
Amount bankDeposits(const Bank& b);  // its customers' sight deposits together
// Who co-signs a BANK_FOUND besides its signer: every founder and role address, once, in address order.
std::vector<Address> bankFoundCosigners(const BankTx& found);

void encode(Writer& w, const BankTable& t);
bool decode(Reader& r, BankTable& t, std::size_t max_text);
Hash256 banksRoot(const BankTable& t);  // zero when empty
// finance_root: zero when there are neither notes nor banks; the notes' root alone while there are no banks.
Hash256 financeRoot(const NoteTable& notes, const BankTable& banks);

}  // namespace primechain::next
