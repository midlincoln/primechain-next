#pragma once
// M2 Notes, part 1: the open notes in the state (monetary-layer.md, "Loans as promissory notes"; the
// transaction is NoteTx in model.hpp). An open note: issuer, holder, schedule, what has been paid so far,
// and the endorsers who answer for it (with recourse). A fully paid note leaves the table; its history
// stays in the blocks (the issuer's credit record). Overdue is computed, never stored.
//
// The table is committed by the block header's finance_root (zero while no note is open, so blocks
// before the first note keep their hash) and, when non-zero, by the state root.
#include "primechain_next/codec.hpp"
#include "primechain_next/model.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace primechain::next {

struct Note {
    Address issuer;
    Address holder;
    std::vector<NotePayment> schedule;  // strictly increasing heights
    Amount paid;                        // applied to the oldest payments first
    std::uint64_t issued{0};            // the main block of the issue
    std::vector<Address> recourse;      // endorsers with recourse, in order of endorsement
    bool operator==(const Note&) const = default;
};

using NoteTable = std::map<Hash256, Note>;

// The sum of the schedule (nullopt on overflow).
std::optional<Amount> noteTotal(const std::vector<NotePayment>& schedule);
// What falls due by the end of block `height` (payments at heights <= height).
Amount noteDueBy(const Note& note, std::uint64_t height);
// What is still to pay (total - paid).
Amount noteOutstanding(const Note& note);
// At chain height `height` (the last block applied): a payment due at or before it is not fully paid.
bool noteOverdue(const Note& note, std::uint64_t height);
// The amount overdue at `height` (0 if none).
Amount noteOverdueAmount(const Note& note, std::uint64_t height);
// The next payment not yet fully covered by `paid` (nullopt when everything is paid).
std::optional<NotePayment> noteNextPayment(const Note& note);

void encode(Writer& w, const Hash256& id, const Note& note);
bool decode(Reader& r, Hash256& id, Note& note, std::size_t max_text);
// finance_root: zero for an empty table, else sha3 over every open note in ID order.
Hash256 financeRoot(const NoteTable& notes);

}  // namespace primechain::next
