#pragma once
// Consensus core (A3.1): two-phase rounds per instance (h, k), following the tested model
// (experiments/prime_blocks/two_phase_model_tests.cpp, Tendermint Algorithm 1) and
// docs/main-chain-design.md sections A3-1..A3-3. In-process only: messages are values handed to
// and returned by Node; the transport (A3.2) and catch-up over the network (A3.3) come later.
// The messages themselves and their encodings are in consensus_messages.hpp (shared library);
// their wire frames in wire.hpp (A3.2 N1).
#include "primechain_next/consensus_messages.hpp"
#include "primechain_next/engine.hpp"

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <variant>
#include <vector>

namespace primechain::next::consensus {

struct Evidence {  // F15: two different signed votes by one signer at one (h, k, r, phase)
    Vote first;
    Vote second;
};

using Message = std::variant<Proposal, Vote, Decision, SyncRequest, RangeSubmission, PrimeSubmission, Transfer,
                             GovernanceTx, RingCommit, RingPayee, RingReveal, RingWork, NoteTx, BankTx, PuzzleTx,
                             CashSubmission>;

struct Timing {  // D11: base 1 s, doubling per round, capped at 60 s; logical milliseconds
    std::uint64_t base_ms{1000};
    std::uint64_t cap_ms{60000};
    std::uint64_t timeout(std::uint64_t round) const;
};

struct Retention {  // A3-3: permanent checkpoints every K blocks, window of W recent blocks
    std::uint64_t checkpoint_interval{1000};
    std::uint64_t window{1000};
};

// A3.2 N2: a decision whose value was being applied when the process stopped. Saved (through the
// before-decide hook) before the engine applies the value, because applying a prime seals a block
// in the Store and applying a ring batch appends to the rings file: after a crash inside that step
// the Store may be one decision ahead of the last saved state. restore() finishes the decision,
// applying the value only if the Store does not hold it yet. `keys`, `set_digest` and `candidates`
// are the instance's context (the engine's own may have changed with the value).
struct Deciding {
    Decision decision;  // the logged form (ring works dropped)
    std::vector<Bytes> keys;
    Hash256 set_digest{};
    std::vector<std::uint32_t> candidates;
};

// Durable consensus state (persist-before-send). A node is restartable from this plus its
// engine's Store; the harness saves it after every event, before outgoing messages leave, and a
// crash happens only between events. The validator program (A3.2 N2) saves it the same way, and
// also from the before-decide hook (Deciding), so a crash inside an event is covered too.
struct Durable {
    std::map<InstanceId, Decision> decisions;
    std::map<InstanceId, Certificate> certificates;
    std::map<Hash256, std::uint64_t> missed;
    std::optional<InstanceId> previous_id;
    Hash256 previous_value{};
    std::vector<Bytes> previous_keys;
    Hash256 previous_digest{};
    std::vector<std::uint32_t> previous_candidates;
    std::set<std::uint64_t> set_change_heights;
    bool previous_ring_batch{false};  // B3.6: the previous decision was a ring batch
    InstanceId id;
    std::uint64_t round{0};
    std::optional<Value> locked;
    std::int64_t locked_round{-1};
    std::optional<Value> valid;
    std::int64_t valid_round{-1};
    std::vector<Vote> sent;           // votes signed in the current instance: re-sent, never re-signed
    std::vector<Proposal> proposed;   // proposals signed in the current instance
    std::optional<Deciding> deciding; // set only in the state saved by the before-decide hook
};

struct Outgoing {
    std::optional<std::uint32_t> to;  // node id; nullopt = broadcast to all peers
    Message message;
};

class Node {
public:
    // Timing and retention come from the parameter table (D20) unless overridden locally (tests).
    Node(Bytes consensus_public, Bytes consensus_secret, Engine engine, Crypto crypto,
         std::optional<Timing> timing = std::nullopt, std::optional<Retention> retention = std::nullopt);
    // Restart from durable state: the engine (reopened from its Store) is advanced through the
    // logged decisions it has not applied yet, and the instance state is restored.
    static Node restore(Bytes consensus_public, Bytes consensus_secret, Engine engine, const Durable& durable,
                        Crypto crypto, std::optional<Timing> timing = std::nullopt,
                        std::optional<Retention> retention = std::nullopt);

    // A3.2 N4: a node that caught up by block files. The engine is at a sealed tip, `tip` is the
    // certificate of the prime decision that sealed it and `tip_keys`/`tip_digest` the set that signed
    // it (nullopt at genesis); `certificates` are the ones kept (A3-3), `set_change_heights` the last
    // blocks of old sets seen. The node starts the next instance (tip + 1, 0) with nothing signed. The
    // proposer-skip counters start at zero: they are agreed data derived from every certificate since
    // genesis, which a catch-up does not carry (they decide only who proposes, so they affect liveness,
    // not safety, and they agree again once each validator has signed or proposed once).
    struct Joined {
        std::optional<Certificate> tip;
        std::vector<Bytes> tip_keys;
        Hash256 tip_digest{};
        std::map<InstanceId, Certificate> certificates;
        std::set<std::uint64_t> set_change_heights;
    };
    static Node join(Bytes consensus_public, Bytes consensus_secret, Engine engine, const Joined& joined, Crypto crypto,
                     std::optional<Timing> timing = std::nullopt, std::optional<Retention> retention = std::nullopt);

    void start(std::uint64_t now, std::vector<Outgoing>& out);
    void receive(const Message& message, std::uint32_t from, std::uint64_t now, std::vector<Outgoing>& out);
    // A3.2 N3: a submission (range, prime, transfer, governance, ring message) handed to the engine, with
    // its outcome for the public port's SUBMISSION_RESULT: accepted into the mempool, already handed to
    // the engine (a duplicate: nothing is done), or refused (`error` says why). receive() does the same
    // for submissions relayed on validator links.
    enum class Submitted : std::uint8_t { Accepted, Duplicate, Refused };
    Submitted submit(const Message& submission, std::uint64_t now, std::vector<Outgoing>& out, std::string& error);
    void tick(std::uint64_t now, std::vector<Outgoing>& out);
    std::optional<std::uint64_t> nextDeadline() const;

    Engine& engine() { return engine_; }
    const Engine& engine() const { return engine_; }
    const InstanceId& instance() const { return id_; }
    std::uint64_t round() const { return round_; }
    std::optional<std::uint32_t> selfIndex() const;
    std::uint32_t proposer(std::uint64_t round) const;  // for the current instance
    static constexpr std::uint64_t kSkipRounds = 3;     // rounds of an instance in which skipping (A3-3) applies
    static std::uint32_t proposerOf(const InstanceId& id, std::uint64_t round, const std::vector<std::uint32_t>& candidates,
                                    std::size_t validators);
    const std::map<InstanceId, Decision>& decisions() const { return decisions_; }
    const std::map<InstanceId, Certificate>& certificates() const { return certificates_; }
    const std::vector<Evidence>& evidence() const { return evidence_; }
    const std::map<Hash256, std::uint64_t>& missedTurns() const { return missed_; }
    std::uint64_t timeoutsFired() const { return timeouts_fired_; }
    const std::set<std::uint64_t>& setChangeHeights() const { return set_change_heights_; }
    Durable durable() const;

    void setRelay(bool relay) { relay_ = relay; }  // re-broadcast newly accepted votes and proposals
    // A3.2 N2: called with the durable state (Deciding set) just before a decided value is applied to
    // the engine; the program writes and flushes it. It must not call back into the node.
    void setBeforeDecide(std::function<void(const Durable&)> hook) { before_decide_ = std::move(hook); }

    // Test hooks for Byzantine behaviour: sign arbitrary votes and proposals with this node's key.
    Vote signVote(const InstanceId& id, std::uint64_t round, Phase phase, const std::optional<Hash256>& value) const;
    void signProposal(Proposal& proposal) const;

private:
    enum class Step : std::uint8_t { Propose, Prevote, Precommit };
    struct Timer {
        std::uint64_t due;
        std::uint8_t kind;  // 0 propose, 1 prevote, 2 precommit
        std::uint64_t round;
    };
    struct RoundState {
        std::optional<Proposal> proposal;
        std::map<std::uint32_t, Vote> prevotes;
        std::map<std::uint32_t, Vote> precommits;
    };

    void loadInstanceContext();
    void resetInstanceState();
    void beginInstance(std::uint64_t now, std::vector<Outgoing>& out);
    void propose(std::uint64_t now, std::vector<Outgoing>& out);
    void startRound(std::uint64_t round, std::uint64_t now, std::vector<Outgoing>& out);
    void evaluate(std::uint64_t now, std::vector<Outgoing>& out);
    void castVote(Phase phase, const std::optional<Hash256>& value, std::vector<Outgoing>& out);
    bool acceptVote(const Vote& vote, bool relay, std::vector<Outgoing>& out);
    bool acceptProposal(const Proposal& proposal);
    bool valid(const Value& value);
    bool validCertified(const Value& value);  // B3.8: a decided value from catch-up
    bool verifyCertificate(const Certificate& c, const std::vector<Bytes>& keys, const Hash256& set_digest) const;
    bool decide(const Value& value, const Certificate& certificate, std::uint64_t now, std::vector<Outgoing>& out);
    void finishDecision(const Value& value, const Certificate& certificate);  // after the value is applied
    bool applyValue(const Value& value, std::string& error);
    void updateMissed(const Certificate& previous);
    std::optional<Certificate> buildCertificate(std::uint64_t round, const Hash256& value) const;
    std::optional<Value> getValue();
    void prune();
    void serve(std::uint32_t to, const InstanceId& from, std::uint64_t now, std::vector<Outgoing>& out);
    void requestSync(std::optional<std::uint32_t> to, std::uint64_t now, std::vector<Outgoing>& out);
    void buffer(const Message& message, const InstanceId& id, std::uint32_t from);
    void broadcast(Message message, std::vector<Outgoing>& out) { out.push_back({std::nullopt, std::move(message)}); }
    void schedule(std::uint8_t kind, std::uint64_t round, std::uint64_t now);
    std::size_t count(const std::map<std::uint32_t, Vote>& votes, const std::optional<Hash256>& value, bool any) const;

    Bytes public_;
    Bytes secret_;
    Engine engine_;
    Crypto crypto_;
    std::optional<Timing> timing_override_;
    std::optional<Retention> retention_override_;
    Timing timing() const;
    Retention retention() const;

    // Current instance.
    InstanceId id_;
    std::vector<Bytes> keys_;              // consensus keys of the active set, in validator order
    Hash256 set_digest_{};
    std::vector<std::uint32_t> candidates_;  // proposer rotation after skipping (A3-3)
    std::uint64_t round_{0};
    Step step_{Step::Propose};
    std::optional<Value> locked_;
    std::int64_t locked_round_{-1};
    std::optional<Value> valid_;
    std::int64_t valid_round_{-1};
    std::map<std::uint64_t, RoundState> rounds_;
    std::set<std::uint64_t> prevote_timer_started_, precommit_timer_started_, polka_done_;
    std::vector<Timer> timers_;
    std::vector<Vote> sent_;
    std::vector<Proposal> proposed_;
    std::map<Hash256, bool> valid_cache_;
    std::map<Hash256, Value> values_;     // values seen in proposals of this instance
    bool resume_{false};
    bool relay_{true};
    std::function<void(const Durable&)> before_decide_;

    // Previous instance (for checking the embedded certificate and updating skip counters).
    std::optional<InstanceId> previous_id_;
    Hash256 previous_value_{};
    std::vector<Bytes> previous_keys_;
    Hash256 previous_digest_{};
    std::vector<std::uint32_t> previous_candidates_;
    bool previous_ring_batch_{false};  // B3.6: no ring batch directly after a ring batch

    std::map<InstanceId, Decision> decisions_;
    std::map<InstanceId, Certificate> certificates_;
    std::map<Hash256, std::uint64_t> missed_;  // consensus-key hash -> consecutive missed proposer turns
    std::vector<Evidence> evidence_;
    std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint8_t, std::uint32_t>, Vote> seen_;
    std::map<InstanceId, std::vector<std::pair<Message, std::uint32_t>>> future_;
    std::set<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint8_t, std::uint32_t>> evidenced_;
    std::map<std::pair<std::uint32_t, InstanceId>, std::uint64_t> last_request_, last_serve_;  // catch-up rate limits
    std::set<Hash256> submitted_;   // submissions already handed to the engine (cleared per block)
    std::size_t buffered_{0};
    std::set<std::uint64_t> set_change_heights_;
    std::uint64_t timeouts_fired_{0};
};

}  // namespace primechain::next::consensus
