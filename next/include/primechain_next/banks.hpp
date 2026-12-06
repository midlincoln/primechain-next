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
// Active (may take deposits) from registered + parameter 84 on, unless frozen. A redemption unpaid after
// parameter 50 blocks freezes the bank and is paid from the reserve account, as far as it reaches.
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
bool bankActive(const Bank& b, std::uint64_t height, std::uint64_t waiting);  // at block `height`
Amount bankDeposits(const Bank& b);  // its customers' sight deposits together
// Who co-signs a BANK_FOUND besides its signer: every founder and role address, once, in address order.
std::vector<Address> bankFoundCosigners(const BankTx& found);

void encode(Writer& w, const BankTable& t);
bool decode(Reader& r, BankTable& t, std::size_t max_text);
Hash256 banksRoot(const BankTable& t);  // zero when empty
// finance_root: zero when there are neither notes nor banks; the notes' root alone while there are no banks.
Hash256 financeRoot(const NoteTable& notes, const BankTable& banks);

}  // namespace primechain::next
