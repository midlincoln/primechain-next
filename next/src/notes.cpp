#include "primechain_next/notes.hpp"
#include "primechain_next/merkle.hpp"

#include <stdexcept>

namespace primechain::next {

std::optional<Amount> noteTotal(const std::vector<NotePayment>& schedule) {
    Amount total;
    for (const auto& p : schedule) {
        const auto sum = total.add(p.amount);
        if (!sum) return std::nullopt;
        total = *sum;
    }
    return total;
}

Amount noteDueBy(const Note& note, std::uint64_t height) {
    Amount due;
    for (const auto& p : note.schedule) {
        if (p.height > height) break;
        due = *due.add(p.amount);  // bounded by the total, checked at issue
    }
    return due;
}

Amount noteOutstanding(const Note& note) {
    const auto total = noteTotal(note.schedule);
    if (!total || *total < note.paid) return Amount{};
    return *total->sub(note.paid);
}

bool noteOverdue(const Note& note, std::uint64_t height) { return note.paid < noteDueBy(note, height); }

Amount noteOverdueAmount(const Note& note, std::uint64_t height) {
    const Amount due = noteDueBy(note, height);
    return note.paid < due ? *due.sub(note.paid) : Amount{};
}

std::optional<NotePayment> noteNextPayment(const Note& note) {
    Amount covered = note.paid;
    for (const auto& p : note.schedule) {
        if (covered < p.amount) return NotePayment{p.height, *p.amount.sub(covered)};
        covered = *covered.sub(p.amount);
    }
    return std::nullopt;
}

void encode(Writer& w, const Hash256& id, const Note& n) {
    w.hash(id);
    w.text(n.issuer);
    w.text(n.holder);
    w.varint(n.schedule.size());
    for (const auto& p : n.schedule) {
        w.varint(p.height);
        w.amount(p.amount);
    }
    w.amount(n.paid);
    w.varint(n.issued);
    w.varint(n.recourse.size());
    for (const auto& a : n.recourse) w.text(a);
}

bool decode(Reader& r, Hash256& id, Note& n, std::size_t max_text) {
    std::uint64_t count = 0;
    if (!r.hash(id) || !r.text(n.issuer, max_text) || !r.text(n.holder, max_text) || !r.varint(count) ||
        count == 0 || count > kMaxNoteSchedule || count > r.remaining())
        return false;
    n.schedule.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        NotePayment p;
        if (!r.varint(p.height) || !r.amount(p.amount)) return false;
        n.schedule.push_back(p);
    }
    if (!r.amount(n.paid) || !r.varint(n.issued) || !r.varint(count) || count > r.remaining()) return false;
    n.recourse.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        Address a;
        if (!r.text(a, max_text)) return false;
        n.recourse.push_back(std::move(a));
    }
    return true;
}

Hash256 financeRoot(const NoteTable& notes) {
    if (notes.empty()) return Hash256{};
    Writer w;
    w.text("primechain-next/finance-notes");
    w.varint(notes.size());
    for (const auto& [id, n] : notes) encode(w, id, n);
    return sha3(w.data());
}

}  // namespace primechain::next
