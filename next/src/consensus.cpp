#include "primechain_next/consensus.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/codec.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <stdexcept>

namespace primechain::next::consensus {

namespace {

constexpr std::size_t kServeBatch = 32;       // decisions per catch-up reply
constexpr std::size_t kMaxBuffered = 20000;   // messages held for future instances

std::string describe(const InstanceId& id, std::uint64_t round) {
    return "(h=" + std::to_string(id.h) + ", k=" + std::to_string(id.k) + ", r=" + std::to_string(round) + ")";
}

}  // namespace

// ---------------------------------------------------------------- timing
// Crypto, the message encodings and certificate checks are in consensus_messages.cpp (shared).

std::uint64_t Timing::timeout(std::uint64_t round) const {
    std::uint64_t t = base_ms;
    for (std::uint64_t i = 0; i < round && t < cap_ms; ++i) t *= 2;
    return std::min(t, cap_ms);
}

// ---------------------------------------------------------------- construction and durable state

Node::Node(Bytes consensus_public, Bytes consensus_secret, Engine engine, Crypto crypto, std::optional<Timing> timing,
           std::optional<Retention> retention)
    : public_(std::move(consensus_public)), secret_(std::move(consensus_secret)), engine_(std::move(engine)),
      crypto_(std::move(crypto)), timing_override_(timing), retention_override_(retention) {
    if (retention_override_ && (retention_override_->window == 0 || retention_override_->checkpoint_interval == 0))
        throw std::invalid_argument("retention window and interval must be positive");
    if (timing_override_ && timing_override_->base_ms == 0) throw std::invalid_argument("timeout base must be positive");
    id_ = {engine_.height() + 1, 0};
    loadInstanceContext();
}

Durable Node::durable() const {
    Durable d;
    for (const auto& [id, decision] : decisions_)
        if (id.h >= engine_.height()) d.decisions.emplace(id, decision);  // the open block must be replayable
    d.certificates = certificates_;
    d.missed = missed_;
    d.previous_id = previous_id_;
    d.previous_value = previous_value_;
    d.previous_keys = previous_keys_;
    d.previous_digest = previous_digest_;
    d.previous_candidates = previous_candidates_;
    d.set_change_heights = set_change_heights_;
    d.previous_ring_batch = previous_ring_batch_;
    d.id = id_;
    d.round = round_;
    d.locked = locked_;
    d.locked_round = locked_round_;
    d.valid = valid_;
    d.valid_round = valid_round_;
    d.sent = sent_;
    d.proposed = proposed_;
    return d;
}

// D20: timeouts and retention are liveness and storage settings, not validity rules: nodes agree on
// every block whatever they use. The table holds the network's agreed values; a node follows them
// for the block being decided unless its operator overrides them locally.
Timing Node::timing() const {
    if (timing_override_) return *timing_override_;
    return {static_cast<std::uint64_t>(engine_.parameter(Param::TimeoutBaseMs)),
            static_cast<std::uint64_t>(engine_.parameter(Param::TimeoutCapMs))};
}

Retention Node::retention() const {
    if (retention_override_) return *retention_override_;
    return {static_cast<std::uint64_t>(engine_.parameter(Param::CheckpointInterval)),
            static_cast<std::uint64_t>(engine_.parameter(Param::CertificateWindow))};
}

Node Node::restore(Bytes consensus_public, Bytes consensus_secret, Engine engine, const Durable& d, Crypto crypto,
                   std::optional<Timing> timing, std::optional<Retention> retention) {
    Node n(std::move(consensus_public), std::move(consensus_secret), std::move(engine), std::move(crypto), timing,
           retention);
    // The store holds every sealed block; decisions inside the open block are replayed from the log.
    // B3.6: a ring batch of the open block is already in the rings file (it is written when
    // decided), so the reopened engine has applied it; it is skipped here. It touches no state that
    // ranges touch, so applying it before the open block's ranges gives the same state.
    for (const auto& [id, decision] : d.decisions) {
        if (id.h <= n.engine_.height()) continue;
        if (decision.value.kind == Value::Kind::RingBatch && n.engine_.lastRingBatchHeight() == id.h &&
            !n.engine_.ringBatches().empty() &&
            primechain::next::encode(n.engine_.ringBatches().back()) == primechain::next::encode(decision.value.ring.batch))
            continue;
        std::string error;
        if (id.h != n.engine_.height() + 1 || !n.applyValue(decision.value, error))
            throw std::runtime_error("restore: cannot replay decision " + describe(id, decision.certificate.round) +
                                     ": " + error);
    }
    n.decisions_ = d.decisions;
    n.certificates_ = d.certificates;
    n.missed_ = d.missed;
    n.previous_id_ = d.previous_id;
    n.previous_value_ = d.previous_value;
    n.previous_keys_ = d.previous_keys;
    n.previous_digest_ = d.previous_digest;
    n.previous_candidates_ = d.previous_candidates;
    n.set_change_heights_ = d.set_change_heights;
    n.previous_ring_batch_ = d.previous_ring_batch;
    n.id_ = d.id;
    if (d.deciding) {
        // A3.2 N2: finish a decision that was being applied when the process stopped. The Store holds
        // its value already if it sealed the block (a prime) or appended the batch (a ring batch).
        const Deciding& x = *d.deciding;
        const Value& v = x.decision.value;
        if (x.decision.id != d.id || x.decision.certificate.id != d.id || x.decision.certificate.value != valueHash(v))
            throw std::runtime_error("restore: the deciding record does not match the instance");
        const bool stored =
            (v.kind == Value::Kind::Prime && n.engine_.height() == d.id.h) ||
            (v.kind == Value::Kind::RingBatch && n.engine_.lastRingBatchHeight() == d.id.h && !n.engine_.ringBatches().empty() &&
             primechain::next::encode(n.engine_.ringBatches().back()) == primechain::next::encode(v.ring.batch));
        if (!stored) {
            std::string error;
            if (d.id.h != n.engine_.height() + 1 || !n.applyValue(v, error))
                throw std::runtime_error("restore: cannot apply the deciding value " + describe(d.id, x.decision.certificate.round) +
                                         ": " + error);
        }
        n.keys_ = x.keys;
        n.set_digest_ = x.set_digest;
        n.candidates_ = x.candidates;
        n.finishDecision(v, x.decision.certificate);
        n.prune();
        if (n.id_.h != n.engine_.height() + 1) throw std::runtime_error("restore: instance does not match the store");
        n.loadInstanceContext();
        return n;  // a new instance: nothing signed in it yet, start() begins it afresh
    }
    if (n.id_.h != n.engine_.height() + 1) throw std::runtime_error("restore: instance does not match the store");
    n.loadInstanceContext();
    n.round_ = d.round;
    n.locked_ = d.locked;
    n.locked_round_ = d.locked_round;
    n.valid_ = d.valid;
    n.valid_round_ = d.valid_round;
    n.sent_ = d.sent;
    n.proposed_ = d.proposed;
    n.resume_ = true;
    return n;
}

Node Node::join(Bytes consensus_public, Bytes consensus_secret, Engine engine, const Joined& j, Crypto crypto,
                std::optional<Timing> timing, std::optional<Retention> retention) {
    Node n(std::move(consensus_public), std::move(consensus_secret), std::move(engine), std::move(crypto), timing, retention);
    const std::uint64_t height = n.engine_.height();
    n.certificates_ = j.certificates;
    n.set_change_heights_ = j.set_change_heights;
    if (j.tip) {
        if (j.tip->id.h != height) throw std::runtime_error("join: the tip certificate is for another height");
        if (j.tip_keys.empty()) throw std::runtime_error("join: no keys for the tip's validator set");
        n.previous_id_ = j.tip->id;
        n.previous_value_ = j.tip->value;
        n.previous_keys_ = j.tip_keys;
        n.previous_digest_ = j.tip_digest;
        n.previous_candidates_.clear();
        for (std::uint32_t i = 0; i < j.tip_keys.size(); ++i) n.previous_candidates_.push_back(i);
        n.certificates_[j.tip->id] = *j.tip;
    } else if (height > 2) {
        throw std::runtime_error("join: a chain past genesis needs the certificate of its tip");
    }
    n.previous_ring_batch_ = false;  // the tip was sealed by a prime decision
    n.id_ = {height + 1, 0};
    n.loadInstanceContext();
    n.prune();
    return n;
}

// ---------------------------------------------------------------- instance context

void Node::loadInstanceContext() {
    keys_.clear();
    for (const auto& v : engine_.validators()) keys_.push_back(v.consensus_key);
    set_digest_ = engine_.validatorSetDigest();
    // A3-3: skip validators with >= M consecutive missed proposer turns; never skip everyone.
    candidates_.clear();
    const u128 m = engine_.parameter(Param::ProposerSkipAfter);  // D20: in force for the instance's block
    for (std::uint32_t i = 0; i < keys_.size(); ++i) {
        const auto it = missed_.find(sha3(keys_[i]));
        if (it == missed_.end() || it->second < m) candidates_.push_back(i);
    }
    if (candidates_.empty())
        for (std::uint32_t i = 0; i < keys_.size(); ++i) candidates_.push_back(i);
}

void Node::resetInstanceState() {
    round_ = 0;
    step_ = Step::Propose;
    locked_.reset();
    locked_round_ = -1;
    valid_.reset();
    valid_round_ = -1;
    rounds_.clear();
    prevote_timer_started_.clear();
    precommit_timer_started_.clear();
    polka_done_.clear();
    timers_.clear();
    sent_.clear();
    proposed_.clear();
    valid_cache_.clear();
    values_.clear();
    seen_.clear();
}

std::optional<std::uint32_t> Node::selfIndex() const {
    for (std::uint32_t i = 0; i < keys_.size(); ++i)
        if (keys_[i] == public_) return i;
    return std::nullopt;
}

// Skipping holds for the first kSkipRounds rounds of an instance; after them every validator takes its
// turn. The missed-turn counts are not in the chain, so a validator that rejoined by block files
// (Node::join) counts from zero and may see other candidates than its peers until the skipped one signs:
// from round kSkipRounds on they agree on the proposer whatever their counts say (2026-12-23).
std::uint32_t Node::proposerOf(const InstanceId& id, std::uint64_t round, const std::vector<std::uint32_t>& candidates,
                               std::size_t validators) {
    if (round >= kSkipRounds) return static_cast<std::uint32_t>((id.h + id.k + round) % validators);
    return candidates[(id.h + id.k + round) % candidates.size()];
}

std::uint32_t Node::proposer(std::uint64_t round) const { return proposerOf(id_, round, candidates_, keys_.size()); }

Vote Node::signVote(const InstanceId& id, std::uint64_t round, Phase phase, const std::optional<Hash256>& value) const {
    Vote v{id, round, phase, value, selfIndex().value_or(0), {}};
    v.signature = crypto_.sign(secret_, voteSigningPayload(engine_.policy().network_id, set_digest_, v));
    return v;
}

void Node::signProposal(Proposal& p) const {
    p.signature = crypto_.sign(secret_, proposalSigningPayload(engine_.policy().network_id, set_digest_, p));
}

// ---------------------------------------------------------------- rounds

void Node::start(std::uint64_t now, std::vector<Outgoing>& out) {
    if (resume_) {
        resume_ = false;
        for (const auto& v : sent_) {  // our own votes count again, and are re-sent, never re-signed
            seen_[{v.id.h, v.id.k, v.round, static_cast<std::uint8_t>(v.phase), v.signer}] = v;
            (v.phase == Phase::Prevote ? rounds_[v.round].prevotes : rounds_[v.round].precommits)[v.signer] = v;
        }
        for (const auto& p : proposed_) {
            rounds_[p.round].proposal = p;
            values_[valueHash(p.value)] = p.value;
        }
        for (const auto* v : {&locked_, &valid_})
            if (*v) values_[valueHash(**v)] = **v;
        for (const auto& v : sent_) broadcast(v, out);
        startRound(round_, now, out);
        return;
    }
    beginInstance(now, out);
}

void Node::beginInstance(std::uint64_t now, std::vector<Outgoing>& out) {
    resetInstanceState();
    loadInstanceContext();
    startRound(0, now, out);
    // Replay messages that arrived early for this instance; drop those for instances now past.
    auto pending = future_.find(id_);
    std::vector<std::pair<Message, std::uint32_t>> replay;
    if (pending != future_.end()) replay = std::move(pending->second);
    for (auto it = future_.begin(); it != future_.end() && it->first <= id_;) {
        buffered_ -= it->second.size();
        it = future_.erase(it);
    }
    const InstanceId here = id_;
    for (const auto& [message, from] : replay) {
        if (id_ != here) {  // an earlier replayed message decided this instance; keep the rest for later
            buffer(message, here, from);
            continue;
        }
        receive(message, from, now, out);
    }
}

void Node::schedule(std::uint8_t kind, std::uint64_t round, std::uint64_t now) {
    const Timing t = timing();
    const std::uint64_t delay = kind == 3 ? 2 * t.base_ms : t.timeout(round);
    timers_.push_back({now + delay, kind, round});
}

std::optional<std::uint64_t> Node::nextDeadline() const {
    std::optional<std::uint64_t> due;
    for (const auto& t : timers_)
        if (!due || t.due < *due) due = t.due;
    return due;
}

std::optional<Value> Node::getValue() {
    Value v;
    if (previous_id_) {
        const auto it = certificates_.find(*previous_id_);
        if (it == certificates_.end()) return std::nullopt;
        v.previous = it->second;
    }
    std::string error;
    if (auto prime = engine_.bestPendingPrime()) {  // a valid prime means the gap is covered: close the block
        auto contents = engine_.buildPrimeContents(*prime, error);
        if (contents) {
            v.kind = Value::Kind::Prime;
            v.prime = *prime;
            v.contents = std::move(*contents);
            return v;
        }
    }
    // B3.6: otherwise alternate. After a main decision a ring batch, if there is one; after a ring
    // batch, main work first (proposed). A ring batch leads only in round 0: once a round has failed
    // (a batch that is late, lost or refused elsewhere), main work goes first, so a batch costs at
    // most one timeout per main decision and never stalls the block. The proposer checks its own
    // batch like everyone else, so a batch it cannot get accepted never displaces a range.
    auto ringBatch = [&]() -> std::optional<Value> {
        if (previous_ring_batch_) return std::nullopt;
        auto batch = engine_.buildRingBatch();
        if (!batch) return std::nullopt;
        Value r = v;
        r.kind = Value::Kind::RingBatch;
        r.ring = std::move(*batch);
        if (!valid(r)) return std::nullopt;
        return r;
    };
    if (round_ == 0)
        if (auto r = ringBatch()) return r;
    if (auto range = engine_.bestPendingRange()) {
        v.kind = Value::Kind::Range;
        v.range = *range;
        return v;
    }
    if (round_ > 0) return ringBatch();
    return std::nullopt;
}

void Node::propose(std::uint64_t now, std::vector<Outgoing>& out) {
    const auto self = selfIndex();
    if (!self || *self != proposer(round_) || step_ != Step::Propose) return;
    for (const auto& p : proposed_)
        if (p.round == round_) return;
    std::optional<Value> value = valid_;
    if (!value) value = getValue();
    if (!value) return;  // nothing to propose yet; a submission arriving later retries
    Proposal p{id_, round_, valid_ ? valid_round_ : -1, *value, *self, {}};
    signProposal(p);
    proposed_.push_back(p);
    const Hash256 h = valueHash(p.value);
    values_[h] = p.value;
    rounds_[round_].proposal = p;
    broadcast(p, out);
    evaluate(now, out);
}

void Node::startRound(std::uint64_t round, std::uint64_t now, std::vector<Outgoing>& out) {
    round_ = round;
    step_ = Step::Propose;
    timers_.clear();
    schedule(0, round, now);  // the proposer too: if it has nothing to propose, the round must still end
    schedule(3, round, now);  // retransmission
    for (const auto& v : sent_)
        if (v.round == round_) step_ = std::max(step_, v.phase == Phase::Precommit ? Step::Precommit : Step::Prevote);
    bool reproposed = false;
    for (const auto& p : proposed_)
        if (p.round == round_) {
            broadcast(p, out);
            reproposed = true;
        }
    if (!reproposed) propose(now, out);
    evaluate(now, out);
}

std::size_t Node::count(const std::map<std::uint32_t, Vote>& votes, const std::optional<Hash256>& value, bool any) const {
    if (any) return votes.size();
    return static_cast<std::size_t>(
        std::count_if(votes.begin(), votes.end(), [&](const auto& e) { return e.second.value == value; }));
}

void Node::castVote(Phase phase, const std::optional<Hash256>& value, std::vector<Outgoing>& out) {
    for (const auto& v : sent_)
        if (v.round == round_ && v.phase == phase) {  // never sign twice: re-send what was signed
            broadcast(v, out);
            return;
        }
    if (!selfIndex()) return;  // observers follow the chain without voting
    const Vote v = signVote(id_, round_, phase, value);
    sent_.push_back(v);
    seen_[{v.id.h, v.id.k, v.round, static_cast<std::uint8_t>(phase), v.signer}] = v;
    (phase == Phase::Prevote ? rounds_[round_].prevotes : rounds_[round_].precommits)[v.signer] = v;
    broadcast(v, out);
}

bool Node::valid(const Value& value) {
    // B3.8: a ring batch without its works is never a valid proposal (it is only how a decided batch is
    // logged); it is accepted only with its certificate (validCertified). Not cached: the same hash
    // belongs to the value with the works.
    if (value.kind == Value::Kind::RingBatch && value.ring_works_dropped) return false;
    // Cash step 3: a proposal carries every spend's proof; one without them is refused, not cached (the
    // same hash belongs to the value with its proofs).
    if (value.kind == Value::Kind::Prime) {
        std::size_t spends = 0;
        for (const auto& c : value.contents.cash) spends += c.kind != CashTxKind::Buy ? 1 : 0;
        if (spends != value.contents.cash_proofs.size()) return false;
        std::size_t at = 0;  // and each must be the one its spend names (the wire checks this too)
        for (const auto& c : value.contents.cash)
            if (c.kind != CashTxKind::Buy && sha3(value.contents.cash_proofs[at++]) != c.proof_hash) return false;
    }
    const Hash256 h = valueHash(value);
    if (const auto it = valid_cache_.find(h); it != valid_cache_.end()) return it->second;
    bool ok = false;
    std::string error;
    if (previous_id_) {
        ok = value.previous && value.previous->id == *previous_id_ && value.previous->value == previous_value_ &&
             verifyCertificate(*value.previous, previous_keys_, previous_digest_);
    } else {
        ok = !value.previous;
    }
    if (ok) {
        switch (value.kind) {
        case Value::Kind::Range: ok = engine_.validateRange(value.range, error); break;
        case Value::Kind::Prime: ok = engine_.checkPrimeValue(value.prime, value.contents, error); break;
        case Value::Kind::RingBatch:  // R1: at most one ring batch between two main decisions
            ok = !previous_ring_batch_ && engine_.checkRingBatch(value.ring, error);
            break;
        default: ok = false;
        }
    }
    valid_cache_[h] = ok;
    return ok;
}

// B3.8: a decided value received with its certificate (catch-up). A ring batch whose works were
// dropped is checked as a certified batch; everything else as a proposal.
bool Node::validCertified(const Value& value) {
    if (value.kind == Value::Kind::Prime && !value.contents.cash.empty()) {  // cash step 3: proofs not needed
        bool ok = previous_id_ ? value.previous && value.previous->id == *previous_id_ && value.previous->value == previous_value_ &&
                                     verifyCertificate(*value.previous, previous_keys_, previous_digest_)
                               : !value.previous;
        std::string error;
        return ok && engine_.checkPrimeValue(value.prime, value.contents, error, /*trust_cash_proofs=*/true);
    }
    if (value.kind != Value::Kind::RingBatch || !value.ring_works_dropped) return valid(value);
    bool ok = previous_id_ ? value.previous && value.previous->id == *previous_id_ && value.previous->value == previous_value_ &&
                                 verifyCertificate(*value.previous, previous_keys_, previous_digest_)
                           : !value.previous;
    std::string error;
    return ok && !previous_ring_batch_ && engine_.checkCertifiedRingBatch(value.ring.batch, value.ring_work_hashes, error);
}

void Node::evaluate(std::uint64_t now, std::vector<Outgoing>& out) {
    const std::size_t n = keys_.size(), q = Engine::quorum(n);
    const InstanceId here = id_;
    for (bool changed = true; changed && id_ == here;) {
        changed = false;
        auto& rs = rounds_[round_];
        const std::uint64_t r = round_;
        // Rules 1-2: prevote on the round's proposal.
        if (step_ == Step::Propose && rs.proposal) {
            const auto& p = *rs.proposal;
            const Hash256 h = valueHash(p.value);
            const bool unlocked = locked_round_ == -1 || valueHash(*locked_) == h;
            if (p.valid_round == -1) {
                castVote(Phase::Prevote, valid(p.value) && unlocked ? std::optional(h) : std::nullopt, out);
                step_ = Step::Prevote;
                changed = true;
            } else if (p.valid_round < static_cast<std::int64_t>(r) &&
                       count(rounds_[static_cast<std::uint64_t>(p.valid_round)].prevotes, h, false) >= q) {
                const bool justified = locked_round_ <= p.valid_round || unlocked;  // justified unlock
                castVote(Phase::Prevote, valid(p.value) && justified ? std::optional(h) : std::nullopt, out);
                step_ = Step::Prevote;
                changed = true;
            }
        }
        // Rule 3: any prevote quorum starts the prevote timer.
        if (step_ == Step::Prevote && count(rs.prevotes, {}, true) >= q && prevote_timer_started_.insert(r).second)
            schedule(1, r, now);
        // Rule 4: a polka for the proposal locks (if still prevoting) and records the valid value.
        if (rs.proposal && step_ != Step::Propose && !polka_done_.count(r)) {
            const Hash256 h = valueHash(rs.proposal->value);
            if (count(rs.prevotes, h, false) >= q && valid(rs.proposal->value)) {
                polka_done_.insert(r);
                if (step_ == Step::Prevote) {
                    locked_ = rs.proposal->value;
                    locked_round_ = static_cast<std::int64_t>(r);
                    castVote(Phase::Precommit, h, out);
                    step_ = Step::Precommit;
                }
                valid_ = rs.proposal->value;
                valid_round_ = static_cast<std::int64_t>(r);
                changed = true;
            }
        }
        // Rule 5: a nil polka.
        if (step_ == Step::Prevote && count(rs.prevotes, std::nullopt, false) >= q) {
            castVote(Phase::Precommit, std::nullopt, out);
            step_ = Step::Precommit;
            changed = true;
        }
        // Rule 6: any precommit quorum starts the precommit timer.
        if (count(rs.precommits, {}, true) >= q && precommit_timer_started_.insert(r).second) schedule(2, r, now);
        // Rule 7: a precommit quorum for a known valid value decides, in any round.
        for (const auto& [round, state] : rounds_) {
            std::map<Hash256, std::size_t> tally;
            for (const auto& [signer, v] : state.precommits)
                if (v.value) ++tally[*v.value];
            for (const auto& [h, c] : tally) {
                if (c < q) continue;
                const auto value = values_.find(h);
                if (value == values_.end()) {  // decided elsewhere, value not seen here: ask for the decision
                    requestSync(std::nullopt, now, out);
                    continue;
                }
                if (!valid(value->second)) continue;
                const auto certificate = buildCertificate(round, h);
                if (certificate) {
                    const Value decided = value->second;
                    decide(decided, *certificate, now, out);
                    return;
                }
            }
        }
        // Rule 8: n - q + 1 distinct senders in a higher round skip ahead to it.
        for (auto it = rounds_.upper_bound(round_); it != rounds_.end(); ++it) {
            std::set<std::uint32_t> senders;
            for (const auto& [signer, v] : it->second.prevotes) senders.insert(signer);
            for (const auto& [signer, v] : it->second.precommits) senders.insert(signer);
            if (it->second.proposal) senders.insert(it->second.proposal->proposer);
            if (senders.size() >= n - q + 1) {
                startRound(it->first, now, out);
                return;
            }
        }
    }
}

void Node::tick(std::uint64_t now, std::vector<Outgoing>& out) {
    while (true) {
        auto it = std::min_element(timers_.begin(), timers_.end(), [](const Timer& a, const Timer& b) { return a.due < b.due; });
        if (it == timers_.end() || it->due > now) return;
        const Timer t = *it;
        timers_.erase(it);
        const InstanceId here = id_;
        if (t.kind == 3) {  // retransmit what this node signed in this instance
            for (const auto& v : sent_) broadcast(v, out);
            for (const auto& p : proposed_)
                if (p.round == round_) broadcast(p, out);
            if (!proposed_.empty() || selfIndex()) propose(now, out);
            schedule(3, round_, now);
            continue;
        }
        if (t.round != round_) continue;
        if (t.kind == 0 && step_ == Step::Propose) {
            ++timeouts_fired_;
            castVote(Phase::Prevote, std::nullopt, out);
            step_ = Step::Prevote;
        } else if (t.kind == 1 && step_ == Step::Prevote) {
            ++timeouts_fired_;
            castVote(Phase::Precommit, std::nullopt, out);
            step_ = Step::Precommit;
        } else if (t.kind == 2) {
            ++timeouts_fired_;
            startRound(round_ + 1, now, out);
            continue;
        } else {
            continue;
        }
        if (id_ == here) evaluate(now, out);
    }
}

// ---------------------------------------------------------------- messages

bool Node::acceptVote(const Vote& vote, bool relay, std::vector<Outgoing>& out) {
    if (vote.signer >= keys_.size() || vote.round > round_ + 1000000) return false;
    const auto key = std::make_tuple(vote.id.h, vote.id.k, vote.round, static_cast<std::uint8_t>(vote.phase), vote.signer);
    const auto existing = seen_.find(key);
    if (existing != seen_.end() && existing->second.value == vote.value) return false;  // duplicate (cheap path)
    if (!crypto_.verify(keys_[vote.signer], voteSigningPayload(engine_.policy().network_id, set_digest_, vote),
                        vote.signature))
        return false;
    if (existing != seen_.end()) {  // F15: equivocation, both votes signed by the same key
        if (evidenced_.insert(key).second) {
            evidence_.push_back({existing->second, vote});
            if (relay) broadcast(vote, out);  // let others see the conflict too
        }
        return false;
    }
    seen_.emplace(key, vote);
    (vote.phase == Phase::Prevote ? rounds_[vote.round].prevotes : rounds_[vote.round].precommits)[vote.signer] = vote;
    if (relay) broadcast(vote, out);
    return true;
}

bool Node::acceptProposal(const Proposal& p) {
    if (p.proposer >= keys_.size() || p.proposer != proposer(p.round) ||
        p.valid_round >= static_cast<std::int64_t>(p.round) || p.valid_round < -1)
        return false;
    auto& slot = rounds_[p.round].proposal;
    if (slot) return false;  // first proposal per round only
    if (!crypto_.verify(keys_[p.proposer], proposalSigningPayload(engine_.policy().network_id, set_digest_, p),
                        p.signature))
        return false;
    slot = p;
    values_.emplace(valueHash(p.value), p.value);
    return true;
}

void Node::buffer(const Message& message, const InstanceId& id, std::uint32_t from) {
    if (buffered_ >= kMaxBuffered) return;
    future_[id].emplace_back(message, from);
    ++buffered_;
}

void Node::requestSync(std::optional<std::uint32_t> to, std::uint64_t now, std::vector<Outgoing>& out) {
    auto& last = last_request_[{to.value_or(UINT32_MAX), id_}];
    if (last != 0 && now < last + timing().base_ms) return;
    last = now + 1;
    out.push_back({to, SyncRequest{id_}});
}

void Node::serve(std::uint32_t to, const InstanceId& from, std::uint64_t now, std::vector<Outgoing>& out) {
    auto& last = last_serve_[{to, from}];
    if (last != 0 && now < last + timing().base_ms) return;
    last = now + 1;
    std::size_t sent = 0;
    for (auto it = decisions_.lower_bound(from); it != decisions_.end() && sent < kServeBatch; ++it, ++sent)
        out.push_back({to, it->second});
}

void Node::receive(const Message& message, std::uint32_t from, std::uint64_t now, std::vector<Outgoing>& out) {
    auto route = [&](const InstanceId& id) {  // 0: current, 1: handled (past or future)
        if (id < id_) {
            serve(from, id, now, out);
            return 1;
        }
        if (id_ < id) {
            buffer(message, id, from);
            requestSync(from, now, out);
            return 1;
        }
        return 0;
    };
    std::string error;
    std::visit(
        [&](const auto& m) {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, Proposal>) {
                if (route(m.id)) return;
                if (acceptProposal(m)) {
                    if (relay_) broadcast(m, out);
                    evaluate(now, out);
                }
            } else if constexpr (std::is_same_v<T, Vote>) {
                if (route(m.id)) return;
                if (acceptVote(m, relay_, out)) evaluate(now, out);
            } else if constexpr (std::is_same_v<T, Decision>) {
                if (m.id < id_) return;
                if (id_ < m.id) {
                    buffer(message, m.id, from);
                    return;
                }
                const Hash256 h = valueHash(m.value);
                if (m.certificate.id != id_ || m.certificate.value != h ||
                    !verifyCertificate(m.certificate, keys_, set_digest_) || !validCertified(m.value))
                    return;
                values_.emplace(h, m.value);
                decide(m.value, m.certificate, now, out);
            } else if constexpr (std::is_same_v<T, SyncRequest>) {
                serve(from, m.from, now, out);
            } else {  // submissions: ranges, primes, transfers, governance, ring traffic (B3.4/B3.6)
                submit(message, now, out, error);
            }
        },
        message);
}

// Submissions are handed to the engine once; refused ones (e.g. anchored to a tip this node has not
// reached yet) are not remembered, so a re-gossiped copy is tried again later.
Node::Submitted Node::submit(const Message& message, std::uint64_t now, std::vector<Outgoing>& out, std::string& error) {
    Submitted result = Submitted::Refused;
    std::visit(
        [&](const auto& m) {
            using T = std::decay_t<decltype(m)>;
            constexpr bool kRange = std::is_same_v<T, RangeSubmission>, kPrime = std::is_same_v<T, PrimeSubmission>,
                           kTransfer = std::is_same_v<T, Transfer>, kGovernance = std::is_same_v<T, GovernanceTx>,
                           kCommit = std::is_same_v<T, RingCommit>, kPayee = std::is_same_v<T, RingPayee>,
                           kReveal = std::is_same_v<T, RingReveal>, kWork = std::is_same_v<T, RingWork>,
                           kNote = std::is_same_v<T, NoteTx>, kBank = std::is_same_v<T, BankTx>,
                           kPuzzle = std::is_same_v<T, PuzzleTx>, kCash = std::is_same_v<T, CashSubmission>;
            if constexpr (kRange || kPrime || kTransfer || kGovernance || kCommit || kPayee || kReveal || kWork || kNote ||
                          kBank || kPuzzle || kCash) {
                const Hash256 h = sha3(primechain::next::encode(m));
                if (submitted_.count(h)) {
                    result = Submitted::Duplicate;
                    return;
                }
                bool ok = false;
                if constexpr (kRange) ok = engine_.submitRange(m, error);
                else if constexpr (kPrime) ok = engine_.submitPrime(m, error);
                else if constexpr (kTransfer) ok = engine_.submitTransfer(m, error);
                else if constexpr (kGovernance) ok = engine_.submitGovernance(m, error);
                else if constexpr (kCommit) ok = engine_.submitRingCommit(m, error);
                else if constexpr (kPayee) ok = engine_.submitRingPayee(m, error);
                else if constexpr (kReveal) ok = engine_.submitRingReveal(m, error);
                else if constexpr (kNote) ok = engine_.submitNote(m, error);
                else if constexpr (kBank) ok = engine_.submitBank(m, error);
                else if constexpr (kPuzzle) ok = engine_.submitPuzzle(m, error);
                else if constexpr (kCash) ok = engine_.submitCash(m.tx, m.proof, error);
                else ok = engine_.submitRingWork(m, error);
                if (!ok) return;
                submitted_.insert(h);
                result = Submitted::Accepted;
                // Ranges, primes, reveals and works can make a value for the open instance.
                if constexpr (kRange || kPrime || kReveal || kWork) propose(now, out);
            } else {
                error = "not a submission";
            }
        },
        message);
    return result;
}

// ---------------------------------------------------------------- certificates and decisions

std::optional<Certificate> Node::buildCertificate(std::uint64_t round, const Hash256& value) const {
    const auto it = rounds_.find(round);
    if (it == rounds_.end()) return std::nullopt;
    Certificate c{id_, round, value, std::vector<std::uint8_t>((keys_.size() + 7) / 8, 0), {}};
    for (const auto& [signer, v] : it->second.precommits)  // std::map: validator order
        if (v.value == value) {
            c.signers[signer / 8] |= static_cast<std::uint8_t>(1u << (signer % 8));
            c.signatures.push_back(v.signature);
        }
    if (c.signatures.size() < Engine::quorum(keys_.size())) return std::nullopt;
    return c;
}

bool Node::verifyCertificate(const Certificate& c, const std::vector<Bytes>& keys, const Hash256& set_digest) const {
    return consensus::verifyCertificate(c, keys, set_digest, engine_.policy().network_id, crypto_);
}

bool Node::applyValue(const Value& value, std::string& error) {
    if (value.kind == Value::Kind::Range) return engine_.applyDecidedRange(value.range, error);
    if (value.kind == Value::Kind::RingBatch)
        return value.ring_works_dropped ? engine_.applyCertifiedRingBatch(value.ring.batch, value.ring_work_hashes, error)
                                        : engine_.applyDecidedRingBatch(value.ring, error);
    submitted_.clear();  // every queued submission was anchored to the previous tip
    return engine_.applyDecidedPrime(value.prime, value.contents, error).has_value();
}

// A3-3: proposer-skip counters, derived only from agreed data (the previous instance's
// certificate embedded in the decided value): rounds before the deciding round were missed
// turns; the deciding round's proposer and every signer reset to zero.
void Node::updateMissed(const Certificate& c) {
    if (previous_candidates_.empty()) return;
    for (std::uint64_t r = 0; r < c.round; ++r) {
        const auto idx = proposerOf(c.id, r, previous_candidates_, previous_keys_.size());
        ++missed_[sha3(previous_keys_[idx])];
    }
    const auto winner = proposerOf(c.id, c.round, previous_candidates_, previous_keys_.size());
    missed_.erase(sha3(previous_keys_[winner]));
    for (std::size_t i = 0; i < previous_keys_.size(); ++i)
        if (c.signers[i / 8] >> (i % 8) & 1) missed_.erase(sha3(previous_keys_[i]));
}

bool Node::decide(const Value& value, const Certificate& certificate, std::uint64_t now, std::vector<Outgoing>& out) {
    if (before_decide_) {  // A3.2 N2: the decision is on disk before the Store can move past the saved state
        Durable d = durable();
        d.deciding = Deciding{Decision{id_, withoutWorks(value), certificate}, keys_, set_digest_, candidates_};
        before_decide_(d);
    }
    std::string error;
    if (!applyValue(value, error))  // the value was validated against this exact state: a bug if it fails
        throw std::logic_error("decided value does not apply at " + describe(id_, certificate.round) + ": " + error);
    finishDecision(value, certificate);
    prune();
    beginInstance(now, out);
    return true;
}

void Node::finishDecision(const Value& value, const Certificate& certificate) {
    if (value.previous) updateMissed(*value.previous);
    decisions_[id_] = Decision{id_, withoutWorks(value), certificate};  // B3.8: works dropped once applied
    certificates_[id_] = certificate;
    previous_id_ = id_;
    previous_value_ = certificate.value;
    previous_keys_ = keys_;
    previous_digest_ = set_digest_;
    previous_candidates_ = candidates_;
    previous_ring_batch_ = value.kind == Value::Kind::RingBatch;
    if (value.kind == Value::Kind::Prime) {
        if (engine_.validatorSetDigest() != set_digest_) set_change_heights_.insert(id_.h);  // last block of the old set
        id_ = {id_.h + 1, 0};
    } else {
        id_ = {id_.h, id_.k + 1};
    }
}

// A3-3 retention: certificates are kept permanently for blocks where the validator set changes and
// every K blocks, and for a window of the last W blocks; decisions (values) only for the window.
void Node::prune() {
    const std::uint64_t tip = engine_.height();
    const Retention kept = retention();
    const std::uint64_t floor = tip > kept.window ? tip - kept.window : 0;
    std::erase_if(certificates_, [&](const auto& e) {
        const std::uint64_t h = e.first.h;
        // Both sides of a set change: the last block of the old set and the first block of the new one.
        const bool transition = set_change_heights_.count(h) || (h > 0 && set_change_heights_.count(h - 1));
        return h <= floor && h % kept.checkpoint_interval != 0 && !transition &&
               (!previous_id_ || e.first != *previous_id_);
    });
    std::erase_if(decisions_, [&](const auto& e) { return e.first.h <= floor; });
}

}  // namespace primechain::next::consensus
