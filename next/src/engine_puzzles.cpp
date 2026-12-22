// Puzzles, part 1 (docs/monetary-layer.md, "Puzzles and prizes" and "Puzzles, part 1"; agreed 2026-12-20).
//
// A puzzle is opened by a validator vote (GovernanceKind::PuzzleOpen) and paid from the Fed fund. Check
// kind 1 is the discrete log in F_p: p comes with a Pratt certificate whose witness g generates F_p*, and
// h is derived from the block sealed just before the opening takes effect, so nobody knows the answer.
// A solver commits (a hash of network, puzzle, solver, salt and answer, with a deposit and the fee), then
// reveals at least one block later. The earliest commit with a valid reveal wins; reveals are accepted
// for the puzzle's reveal window after the first valid one. Puzzle transactions are never included as
// refused: an invalid one is left out by the proposer and makes a replayed block invalid.
#include "primechain_next/engine.hpp"
#include "primechain_next/ec.hpp"
#include "primechain_next/pratt.hpp"

#include <algorithm>
#include <stdexcept>

namespace primechain::next {

namespace {
bool live(const Puzzle& z) { return z.status == Puzzle::Status::Opening || z.status == Puzzle::Status::Open; }
}  // namespace

// ---------------------------------------------------------------- the opening vote

bool Engine::checkPuzzleProposal(const GovernanceProposal& p, std::string& error) const {
    if (p.kind == GovernanceKind::PuzzleClose) {
        if (p.puzzle_id == Hash256{}) { error = "governance: a puzzle close names a puzzle"; return false; }
        return true;
    }
    if (p.kind != GovernanceKind::PuzzleOpen) return true;
    const auto& z = p.puzzle;
    if (z.check != kPuzzleDiscreteLog && z.check != kPuzzleEcLog) { error = "governance: unknown puzzle check kind"; return false; }
    if (z.p < 11) { error = "governance: the puzzle prime is too small"; return false; }
    if (z.prize == Amount{}) { error = "governance: a puzzle needs a prize"; return false; }
    if (z.reveal_window == 0 || z.reveal_window > kMaxPuzzleRevealWindow) {
        error = "governance: the reveal window is 1 to " + std::to_string(kMaxPuzzleRevealWindow) + " blocks";
        return false;
    }
    // The certificate proves p prime with witness g of order p - 1: g generates F_p*, so every h has a log.
    std::string why;
    if (!checkPratt(z.p, z.witness, z.factors, z.steps, why)) { error = "governance: the puzzle prime's certificate fails: " + why; return false; }
    if (z.check == kPuzzleDiscreteLog) {
        const PuzzleSpec plain{z.check, z.p, z.witness, z.factors, z.steps, z.prize, z.deposit, z.reveal_window, z.explanation};
        if (!(plain == z)) { error = "governance: a discrete log puzzle carries curve fields"; return false; }
        return true;
    }
    return checkEcPuzzleSpec(z, error);
}


// ---------------------------------------------------------------- PUZZLE transactions

bool Engine::checkPuzzleForm(const PuzzleTx& t, std::string& error) const {
    if (t.version != kVersion1) { error = "unsupported puzzle transaction version"; return false; }
    if (t.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (t.solver.empty()) { error = "missing solver"; return false; }
    if (t.puzzle == Hash256{}) { error = "missing puzzle"; return false; }
    if (t.kind == PuzzleKind::Commit) {
        if (t.nonce == 0) { error = "nonces start at 1"; return false; }
        if (!ledger_.isMainPrime(t.deposit_asset)) { error = "unknown deposit asset"; return false; }
        return checkSigned(puzzleSigningPayload(t), t.solver, t.public_key, t.signature, error);
    }
    if (t.kind != PuzzleKind::Reveal) { error = "unknown puzzle transaction kind"; return false; }
    if (t.salt.size() != kPuzzleSaltBytes) { error = "a reveal's salt is 32 bytes"; return false; }
    if (t.answer < 0) { error = "a negative answer"; return false; }
    return true;
}

bool Engine::submitPuzzle(const PuzzleTx& t, std::string& error) {
    if (pending_puzzles_.size() >= parameter(Param::TransfersPerBlock)) {  // [8] waiting, as the other lists
        error = "busy: the mempool holds the most puzzle transactions parameter 8 allows";
        return false;
    }
    if (!checkPuzzleForm(t, error)) return false;
    const auto it = puzzles_.find(t.puzzle);
    if (it == puzzles_.end() || !live(it->second)) { error = "no open puzzle with that ID"; return false; }
    std::optional<std::uint64_t> n;
    if (t.kind == PuzzleKind::Commit) {
        if (t.nonce <= nonce(t.solver)) { error = "nonce already used"; return false; }
        if (arrested(t.solver)) { error = arrestText(t.solver); return false; }
        const auto cost = t.deposit.add(Amount::fromRaw(parameter(Param::MinFee)));
        if (!cost || !canPay(t.solver, t.deposit_asset, *cost)) { error = "insufficient balance for the deposit and fee"; return false; }
        n = t.nonce;
    }
    if (!admitWaiting(kWaitPuzzles, t.solver, n, encode(t), error)) return false;
    pending_puzzles_.push_back(t);
    return true;
}

bool Engine::applyPuzzle(const PuzzleTx& t, std::uint64_t index, std::string& error) {
    const std::uint64_t h = height_ + 1;
    const auto it = puzzles_.find(t.puzzle);
    if (it == puzzles_.end()) { error = "no puzzle with that ID"; return false; }
    Puzzle& z = it->second;
    if (z.status != Puzzle::Status::Open) { error = "the puzzle is not open"; return false; }
    if (t.kind == PuzzleKind::Commit) {
        if (z.first_valid != 0) { error = "the puzzle is solved and in its reveal window: commits are closed"; return false; }
        if (z.commits.size() >= kMaxPuzzleCommits) { error = "the puzzle holds the most open commits allowed (64)"; return false; }
        if (std::any_of(z.commits.begin(), z.commits.end(), [&](const PuzzleCommitRecord& c) { return c.commitment == t.commitment; })) {
            error = "commitment already recorded";
            return false;
        }
        if (arrested(t.solver)) { error = arrestText(t.solver); return false; }
        if (t.deposit != z.spec.deposit) { error = "deposit differs from the puzzle's deposit"; return false; }
        if (t.nonce != nonce(t.solver) + 1) { error = "nonce out of order"; return false; }
        const AssetId asset = AssetId::main(t.deposit_asset);
        const Amount fee = Amount::fromRaw(parameter(Param::MinFee));
        const std::optional<Amount> cost = t.deposit.add(fee);
        if (!cost) { error = "deposit and fee overflow"; return false; }
        if (ledger_.owned(asset, t.solver) < *cost) { error = "insufficient balance for the deposit and fee"; return false; }
        if (!t.public_key.empty() && !registerKey(t.solver, t.public_key, error)) return false;
        if (policy_.report_changes) {  // T1a: the deposit (held by nobody until settled) and the fee
            const Hash256 item = sha3(encode(t));
            if (t.deposit != Amount{}) noteChange(BalanceChange::Kind::Sent, t.solver, asset, true, t.deposit, item);
            noteChange(BalanceChange::Kind::Fee, t.solver, asset, true, fee, item);
        }
        if (const SpendRefusal refused = ledger_.debit(asset, t.solver, *cost, h); refused != SpendRefusal::None)
            throw std::logic_error(std::string("ledger refused a checked puzzle deposit: ") + refusalText(refused));
        if (fee != Amount{}) ledger_.creditPool(asset, fee);
        setNonce(t.solver, t.nonce);
        PuzzleCommitRecord c;
        c.height = h;
        c.index = index;
        c.solver = t.solver;
        c.commitment = t.commitment;
        c.deposit_asset = t.deposit_asset;
        c.deposit = t.deposit;
        z.commits.push_back(std::move(c));
        return true;
    }
    // Reveal.
    if (z.first_valid != 0 && h > z.first_valid + z.spec.reveal_window) { error = "the reveal window has ended"; return false; }
    const Hash256 commitment = puzzleCommitment(policy_.network_id, t.puzzle, t.solver, t.salt, t.answer);
    const auto c = std::find_if(z.commits.begin(), z.commits.end(),
                                [&](const PuzzleCommitRecord& x) { return x.commitment == commitment && x.solver == t.solver; });
    if (c == z.commits.end()) { error = "no open commit matches this reveal"; return false; }
    if (c->revealed) { error = "already revealed"; return false; }
    if (c->height >= h) { error = "a reveal comes at least one block after its commit"; return false; }
    if (!puzzleAnswerValid(z, t.answer, error)) return false;
    c->revealed = true;
    if (z.first_valid == 0) {
        z.first_valid = h;
        z.answer = t.answer;  // g generates F_p* and x < p - 1: every valid answer is this same x
    }
    return true;
}

// ---------------------------------------------------------------- per block

// Openings scheduled at this height take their prize from the Fed fund, or are dropped if it holds less.
void Engine::fundPuzzles() {
    const std::uint64_t h = height_ + 1;
    for (auto it = puzzles_.begin(); it != puzzles_.end();) {
        Puzzle& z = it->second;
        if (z.status != Puzzle::Status::Opening) { ++it; continue; }
        if (mainHeld(fedFundAddress()) < z.spec.prize) {
            it = puzzles_.erase(it);  // never opened: nothing moved
            continue;
        }
        const Amount moved = moveMain(fedFundAddress(), puzzleVaultAddress(it->first), z.spec.prize, it->first);
        if (moved != z.spec.prize) throw std::logic_error("the Fed fund refused a checked puzzle prize");
        z.status = Puzzle::Status::Open;
        z.opened = h;
        ++it;
    }
}

// After the block's puzzle transactions: a puzzle whose reveal window has ended pays its winner; commits
// that waited too long expire; a puzzle being closed returns its prize. Valid revealers get their deposit
// back; deposits of commits never revealed go to the fee pool (closing returns them too).
void Engine::puzzleStep() {
    const std::uint64_t h = height_ + 1;
    auto refund = [&](const PuzzleCommitRecord& c, const Hash256& item) {
        if (c.deposit == Amount{}) return;
        const AssetId asset = AssetId::main(c.deposit_asset);
        if (policy_.report_changes) noteChange(BalanceChange::Kind::Received, c.solver, asset, false, c.deposit, item);
        ledger_.credit(asset, c.solver, c.deposit, h);
    };
    auto forfeit = [&](const PuzzleCommitRecord& c) {
        if (c.deposit != Amount{}) ledger_.creditPool(AssetId::main(c.deposit_asset), c.deposit);
    };
    for (auto& [id, z] : puzzles_) {
        if (z.status == Puzzle::Status::Closing) {
            moveMain(puzzleVaultAddress(id), fedFundAddress(), mainHeld(puzzleVaultAddress(id)), id);
            for (const auto& c : z.commits) refund(c, id);
            z.commits.clear();
            z.status = Puzzle::Status::Closed;
            z.settled = h;
            continue;
        }
        if (z.status != Puzzle::Status::Open) continue;
        if (z.first_valid != 0 && h >= z.first_valid + z.spec.reveal_window) {
            const PuzzleCommitRecord* best = nullptr;
            for (const auto& c : z.commits)
                if (c.revealed && (!best || c.height < best->height || (c.height == best->height && c.index < best->index))) best = &c;
            if (!best) throw std::logic_error("a puzzle with a valid reveal has no revealed commit");
            z.winner = best->solver;
            moveMain(puzzleVaultAddress(id), z.winner, mainHeld(puzzleVaultAddress(id)), id);
            for (const auto& c : z.commits) (c.revealed ? refund(c, id) : forfeit(c));
            z.commits.clear();
            z.status = Puzzle::Status::Solved;
            z.settled = h;
            continue;
        }
        if (z.first_valid == 0)  // while a window is open every commit stays, so the earliest can still reveal
            std::erase_if(z.commits, [&](const PuzzleCommitRecord& c) {
                if (c.revealed || c.height + kPuzzleCommitLife >= h) return false;
                forfeit(c);
                return true;
            });
    }
}

// ---------------------------------------------------------------- state

void Engine::encodePuzzles(Writer& w) const {
    w.varint(puzzles_.size());
    for (const auto& [id, z] : puzzles_) encode(w, id, z);
}

bool Engine::decodePuzzles(Reader& r, std::string& error) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count == 0 || count > r.remaining()) { error = "bad puzzle count"; return false; }
    for (std::uint64_t i = 0; i < count; ++i) {
        Hash256 id{};
        Puzzle z;
        if (!decode(r, id, z, policy_.limits)) { error = "bad puzzle"; return false; }
        if (!puzzles_.emplace(id, std::move(z)).second) { error = "duplicate puzzle"; return false; }
    }
    return true;
}

Hash256 Engine::puzzlesRoot() const {
    Writer w;
    w.text("primechain-next/puzzle-table");
    encodePuzzles(w);
    return sha3(w.data());
}

}  // namespace primechain::next
