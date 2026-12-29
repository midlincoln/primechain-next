#pragma once
// In-memory main-chain engine (A2.1 + A2.2). One authoritative state, updated incrementally;
// nothing is reloaded per request (see docs/v1-baseline-measurements.md). Optional persistence
// (D19) appends every sealed block to a Store and snapshots the state every K blocks.
#include "primechain_next/assets.hpp"
#include "primechain_next/consensus_messages.hpp"
#include "primechain_next/journal.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/banks.hpp"
#include "primechain_next/cash.hpp"
#include "primechain_next/notes.hpp"
#include "primechain_next/parameters.hpp"
#include "primechain_next/registry.hpp"
#include "primechain_next/store.hpp"
#include <array>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace primechain::next {

// Testnet 2: snapshots without the divisor map (D2 revised) and with the asset tree's order (D21).
constexpr std::uint64_t kSnapshotVersion = 2;

// Cash step 3: one kind of note (series, denomination) as validators keep it (light state).
using CashKindId = std::pair<std::uint32_t, std::uint32_t>;
// Cash claims (monetary-layer.md, "Claims on a closed kind"): a kind closed for good, and how its vault is paid out.
struct CashClosing {
    std::uint64_t closed{0};           // the first block that takes seals and claims
    std::uint64_t claim_end{0};        // the last block of the claim window: the share is set in it
    std::uint64_t late_end{0};         // the last block that takes a claim
    std::uint64_t claims{0};           // notes claimed; the state store lists them in the order they are paid
    std::uint64_t paid{0};             // the first `paid` of them are settled
    bool rated{false};                 // the share is set
    Amount rate;                       // what each claimed note gets: the note's value at most
    Amount left;                       // the vault's units not paid out yet (once rated)
    bool done{false};                  // the rest is in the Fed fund: nothing more happens
    Hash256 chain{};                   // h = sha3(h || claim), over every claim taken
    bool operator==(const CashClosing&) const = default;
};
struct CashKindState {
    CashRole role{CashRole::Value};
    cash::Tree tree;
    std::vector<cash::Digest> roots;          // the last kCashRecentRoots, oldest first: one per block that changed the tree
    std::uint64_t spent{0};                   // nullifiers recorded (two per spend: one in each kind)
    Hash256 nullifier_chain{};                // h = sha3(h || nullifier), over every nullifier in order
    bool frozen{false};
    std::optional<CashClosing> closing;       // closed for good (then frozen too)
    std::uint64_t window{0}, window_outstanding{0}, window_redeemed{0};  // the redemption speed limit
    std::uint64_t lots_head{0}, lots_tail{0};  // the vault's lots in the state store, oldest first
    Amount head_used;                         // already paid out of the lot at lots_head
    Hash256 lots_chain{};                     // h = sha3(h || lot), over every lot added
    bool changed{false};                      // the tree changed in the open block (not state)
    bool operator==(const CashKindState&) const = default;
};

struct Policy {
    std::string network_id{"primechain-next-dev"};
    Limits limits;
    // Genesis starting values of some parameters (D20); they seed the parameter table and are
    // changed afterwards only by vote. Other parameters start from `parameters`, else their defaults.
    std::uint64_t reward_micro_units{1000000};  // D8
    std::uint64_t min_fee_micro_units{10};      // per piece (founder, 2026-12-27; v1: 1 per transfer)
    std::uint64_t max_outputs{1000};            // D16 bulk-send cap
    std::uint64_t epoch_length{100};            // D17: the fee pool goes to the Fed fund every N blocks
    std::uint64_t governance_notice{100};       // A3-2: minimum blocks between quorum and effect
    std::uint64_t proposer_skip_after{3};       // A3-3: skip a proposer after M consecutive missed turns
    ParameterValues parameters;                 // overrides of other starting values, by parameter id
    std::uint64_t snapshot_interval{1000};      // D19: local setting: a persistent engine keeps the blocks of the last N in memory
    std::uint64_t state_map_bytes{64ull << 30}; // state store: LMDB address space (grows when full); local setting
    // T1a: report the balance changes of every height applied (Engine::lastChanges), for a follower's
    // index. A local setting, not a protocol parameter: not in the digest, and it changes no state.
    bool report_changes{false};
    // Ring mortgages: the shortest grace and the auction's length, protocol values (30 days, a week). Tests and
    // test networks (genesis file) may shorten them; a value other than the protocol's is part of digest(), so every node of a network agrees.
    std::uint64_t lien_min_grace{kLienMinGrace};
    std::uint64_t auction_blocks{kAuctionBlocks};
    // Side chains (docs/side-chains.md; experiment 2026-12-20): 0 = the chain starts at 2 (D7). Otherwise
    // genesis seeds the two largest primes below side_start instead of 2 and 3, and mining continues above
    // them. Part of digest() only when set, so networks without it keep their genesis.
    std::uint64_t side_start{0};
    ParameterValues genesisParameters() const;
    Hash256 digest() const;                     // genesis configuration: network, limits, starting table
};

// T1a (docs/t1-plan.md): one balance change of an address in the height being applied (its ring batch,
// then its block), for a follower's index. Not state: never encoded, and no root covers it.
struct BalanceChange {
    enum class Kind : std::uint8_t {
        Sent = 1,          // one per output, on the sender
        Received = 2,      // one per output, on the receiver
        Fee = 3,           // a transfer's or a ring commit's fee, on its sender
        RangeReward = 4,   // D8
        PrimeReward = 5,   // D8
        Distribution = 6,  // D17: the fee pool, paid to the Fed fund
        RingDeposit = 7,   // B3.4
        RingRefund = 8,    // B3.4
        RingAward = 9,     // R11: a new ring prime's issuance due to an address
        FedTax = 10        // [92]: the Fed fund's share of a main reward (its share of a ring prime is a RingAward)
    };
    Kind kind{Kind::Sent};
    MoneyCause cause{MoneyCause::None};  // history labels: what moved it (set by Engine::Cause scopes)
    Address address;
    AssetId asset;
    bool negative{false};
    Amount amount;     // never zero
    Hash256 item{};    // sent, received, fee, ring-deposit, ring-refund: the item (sha3 of its canonical encoding)
    Integer start{0};  // range-reward: the accepted range [start, end]; prime-reward: start = end = the prime
    Integer end{0};
};

// D18: the genesis validator set (a trusted configuration, like v1's validators.txt).
struct Genesis {
    std::vector<ValidatorRecord> validators;
};


// Admission to the waiting lists (memory audit 2026-12-17): local policy of each validator.
constexpr std::size_t kMaxWaitingPerSender = 16;
constexpr std::uint64_t kMaxNonceAhead = 16;
constexpr std::size_t kMaxWaitingBytes = 32u << 20;
constexpr std::uint64_t kMaxWaitingBlocks = 1000;

class Engine {
public:
    // Throws std::invalid_argument if a genesis validator binding is invalid.
    explicit Engine(Policy policy = {}, Genesis genesis = {});

    const Policy& policy() const { return policy_; }
    std::uint64_t height() const { return height_; }
    const Integer& chainFrontier() const { return chain_frontier_; }
    const Integer& acceptedFrontier() const { return accepted_frontier_; }
    const Hash256& tip() const { return tip_; }
    // Blocks held in memory: the whole chain for an in-memory engine, or for an opened one the
    // blocks since the latest snapshot, loaded or written (from that snapshot's block on when it was
    // written while running, B3.7); the full history is in the Store.
    const std::vector<Block>& blocks() const { return blocks_; }
    std::size_t pendingCount() const { return pending_.size(); }
    std::size_t pendingTransferCount() const { return pending_transfers_.size(); }
    Amount balance(const Address& address, const Integer& asset) const;
    Amount mainBalance(const Address& address) const { return mainHeld(address); }  // all main-chain primes together
    Amount feePoolBalance(const Integer& asset) const;  // validator fee pool (D16)
    // B3.3: balances are kept in the asset ledger, with an ownership history (b3-plan item 5),
    // so main-chain primes and ring primes follow one rule.
    const AssetLedger& assets() const { return ledger_; }
    // R6, rule 4: the terms a ring opened in block `height` gets from the parameters in force.
    RingTerms ringTermsAt(std::uint64_t height) const;
    std::uint64_t nonce(const Address& address) const; // last used nonce (0 = none yet)
    // Bank drill fix 1: the transactions the last applied block included as refused, with this engine's
    // reason text (not chain data: another version may word it differently).
    const std::vector<std::pair<Hash256, std::string>>& lastRefusals() const { return last_refusals_; }
    const std::vector<ValidatorRecord>& validators() const { return validators_; }
    const std::map<Hash256, std::uint64_t>& bannedKeys() const { return banned_; }
    Hash256 validatorSetDigest() const { return validatorEpochDigest(); }
    Hash256 stateRoot() const;
    static std::size_t quorum(std::size_t n) { return consensus::quorum(n); }  // ceil(2n/3)

    // Governance (A3-2): votes and ready messages are tallied on chain.
    bool submitGovernance(const GovernanceTx& tx, std::string& error);  // form and signature only
    std::uint64_t minFee() const { return static_cast<std::uint64_t>(parameter(Param::MinFee)); }
    // D20: the value in force for the next block (height() + 1), or for any block height.
    u128 parameter(Param id) const { return params_.value(id, height_ + 1); }
    u128 parameterAt(Param id, std::uint64_t height) const { return params_.value(id, height); }
    std::uint64_t curveWorkChecks() const { return curve_memo_->checks; }  // item sets checked so far
    const ParameterTable& parameters() const { return params_; }
    std::size_t pendingGovernanceCount() const { return pending_governance_.size(); }
    std::size_t scheduledChanges() const { return scheduled_.size(); }
    std::size_t readyCount() const { return ready_.size(); }  // recorded "ready" messages
    std::size_t votesFor(const Hash256& proposal_id) const;
    // T1a: the proposals with votes on chain that have not lapsed (each with its number of votes), and the
    // changes scheduled (effective height, proposal).
    std::vector<std::pair<GovernanceProposal, std::size_t>> proposalTallies() const;
    const std::vector<std::pair<std::uint64_t, GovernanceProposal>>& scheduledProposals() const { return scheduled_; }

    // Hooks for consensus (A3-1): the proposer builds a value from its queues; every validator
    // checks a proposed value objectively against its own state, and applies a decided value
    // identically, so engines stay bit-identical.
    using PrimeContents = next::PrimeContents;  // consensus_messages.hpp (shared library, A3.2)
    std::optional<RangeSubmission> bestPendingRange() const;  // highest end, ties by arrival
    bool applyDecidedRange(const RangeSubmission& range, std::string& error);
    bool submitPrime(const PrimeSubmission& prime, std::string& error);  // form and signature only
    std::optional<PrimeSubmission> bestPendingPrime() const;           // first one valid now
    std::optional<PrimeContents> buildPrimeContents(const PrimeSubmission& prime, std::string& error, const Bytes& signers = {}) const;
    // trust_cash_proofs: a decided value received with its certificate (catch-up) need not carry the
    // proofs of its cash spends (memory audit finding 3).
    bool checkPrimeValue(const PrimeSubmission& prime, const PrimeContents& contents, std::string& error,
                         bool trust_cash_proofs = false) const;
    std::optional<Block> applyDecidedPrime(const PrimeSubmission& prime, const PrimeContents& contents,
                                           std::string& error);

    // Ranges (D1, D2, D4).
    bool validateRange(const RangeSubmission& range, std::string& error) const;
    bool submitRange(const RangeSubmission& range, std::string& error);  // validate, then queue
    // Decide the next queued batch: highest end wins, ties by earliest arrival in this node's
    // queue; its tail [accepted frontier + 1, end] is accepted. Batches that end at or below
    // the new accepted frontier become stale and are dropped.
    std::optional<AcceptedRange> decideNextRange();

    // Transfers (D16). Submission checks form, signature, cap, fee minimum and that the nonce is
    // ahead of the sender's last nonce; balances and exact nonce order are checked at inclusion.
    bool submitTransfer(const Transfer& transfer, std::string& error);

    // Closing prime (D5) and block construction: transfers in submission order (invalid ones
    // are dropped), then rewards (D8), then the epoch distribution (D17). Single-node convenience
    // (tests, tools): if reveals are queued and no ring batch was applied for this block yet, a
    // ring batch carrying only those reveals is applied first, as a proposer would (B3.6).
    bool validatePrime(const PrimeSubmission& prime, std::string& error) const;
    std::optional<Block> closeBlock(const PrimeSubmission& prime, std::string& error);

    // B3.4: opening rings (ring-records.md section 2, R2, R3, R5, R6). Submission checks form and
    // signature (and, for a commit, that gate 1 is open now); state is checked at inclusion.
    // A reveal is accepted for the queue only if it matches an unexpired sealed commit, so
    // unmatched reveals cost nothing. Reveals are carried by ring batches (B3.6).
    bool submitRingCommit(const RingCommit& commit, std::string& error);
    bool submitRingPayee(const RingPayee& payee, std::string& error);
    bool submitRingReveal(const RingReveal& reveal, std::string& error);
    const RingRegistry& rings() const { return registry_; }
    const LienTable& liens() const { return liens_; }  // ring mortgages
    const std::set<Hash256>& accountLiens() const { return account_liens_; }  // account liens: their notes
    const DiversionTable& diversions() const { return diverted_; }           // rings whose income goes to a creditor
    const AuctionTable& auctions() const { return auctions_; }               // ring mortgages: rings at auction
    // Ring mortgages, part 2: liens from a version 3 issue (30-day grace, auction, income counted toward the
    // arrears); version 2 liens keep the part 1 rules, so earlier blocks replay as they were applied.
    const std::set<std::uint64_t>& auctionLiens() const { return auction_liens_; }
    // Account liens: `a` has an account-lien note with a payment overdue (at the last block applied).
    bool arrested(const Address& a) const;
    // a's account-lien notes with a payment overdue, oldest issue first.
    std::vector<Hash256> overdueAccountLiens(const Address& a) const;
    // What happened to commits at the latest open height: its ring batch (reveals, openings) and its
    // main block (expiry, openings). Not state.
    const std::vector<RingOutcome>& lastRingOutcomes() const { return ring_outcomes_; }
    // T1a: with Policy::report_changes, every balance change of the latest height that had one (its ring
    // batch, then its block, in the order applied), and the balance (owned) of each (asset, address) they
    // touch before the first of them. They describe height lastChangesHeight(); a later height without
    // changes leaves them as they were. Not state.
    const std::vector<BalanceChange>& lastChanges() const { return changes_; }
    // T1a: each (asset, address) in lastChanges() with its balance before the block (for tests and checks).
    const std::map<std::pair<AssetId, Address>, Amount>& lastChangesBefore() const { return changes_before_; }
    std::uint64_t lastChangesHeight() const { return changes_height_; }
    const std::map<std::pair<AssetId, Address>, Amount>& lastBalancesBefore() const { return changes_before_; }
    std::size_t pendingRingCount() const {
        return pending_ring_commits_.size() + pending_ring_payees_.size() + pending_ring_reveals_.size();
    }

    // B3.5: mining rings (ring-records.md section 3; rings-design.md R7-R10, R13; rule A4).
    // A RING_WORK is checked in full at submission (form, signature, size, segments per signature,
    // every row against the ring record) and queued; it stays queued until every segment in it is
    // recorded. Each segment competes on its own (D4): the proposer takes, at each ring's next
    // prime, the queued work that reaches furthest (ties by arrival) and accepts its segments from
    // there on. A ring batch is for the next main block h = height() + 1 (its rows count from h,
    // R13) and is applied before that block's prime; at most one per main block (proposed).
    // B3.6: the batch is the third kind of consensus decision; it also carries the RING_REVEALs
    // (applied after its ring blocks, then the R5 openings for h). Batches touching a paused ring,
    // and every batch under a pause of all rings (parameter 36), are refused.
    using RingBatchValue = next::RingBatchValue;  // the batch and the signed works it names (D15)
    bool submitRingWork(const RingWork& work, std::string& error);
    // B3.8 (parameters 67-71): the cost of a ring batch in units, counted from what it contains with
    // the weights in force at its block h: per attached work (one signature check each), per row, per
    // generator by the square of its larger coefficient's bytes, per reveal by its certificate's
    // bytes. A batch over the budget is invalid unless it holds a single item (one reveal, or one
    // segment), so every valid reveal and every segment can always be recorded.
    struct RingBatchCostOf {
        u128 cost{0};
        std::uint64_t works{0}, rows{0}, generators{0}, generator_units{0}, reveals{0}, certificate_chunks{0}, items{0};
    };
    RingBatchCostOf ringBatchCost(const RingBatch& batch, std::uint64_t height) const;
    std::size_t pendingRingWorkCount() const { return pending_works_.size(); }
    std::uint64_t fullWorkChecks() const { return full_work_checks_; }  // B3.8: signature checks of works (statistics)
    static constexpr std::size_t kWorkCacheMax = 4096;                    // B3.8: works remembered as checked, at most
    std::size_t checkedWorks() const;
    std::optional<RingBatchValue> buildRingBatch() const;                     // the proposer (reveals first)
    bool checkRingBatch(const RingBatchValue& value, std::string& error) const;  // every validator, on a copy
    // The decided batch: the works must match the groups (hash, miner, segments), then every ring
    // block is checked and applied; with persistence it is appended to the rings file and its rows
    // are written to the row index before returning.
    bool applyDecidedRingBatch(const RingBatchValue& value, std::string& error);
    // B3.8 (b3.7-measurements.md item 13): a ring batch decided by a quorum, without its signed works
    // (they are journal data once applied, D15; the consensus log keeps only the batch and the
    // hashes of the attached works). `work_hashes` must be exactly the works the groups name, each
    // once; the rows are checked against the rings as in a replay from the rings file. The signatures
    // and the copy of each group from its signed work were checked by the validators that certified
    // the batch (as for ranges in blocks, which keep the submission hash and not the signature).
    bool checkCertifiedRingBatch(const RingBatch& batch, const std::vector<Hash256>& work_hashes, std::string& error) const;
    bool applyCertifiedRingBatch(const RingBatch& batch, const std::vector<Hash256>& work_hashes, std::string& error);
    // Ring batches applied by this engine (for an opened one: since the latest snapshot, as blocks()).
    const std::vector<RingBatch>& ringBatches() const { return ring_batches_; }
    std::uint64_t lastRingBatchHeight() const { return last_ring_batch_; }
    // B3.6 (R2): every ring paused, for block `height` (parameter 36).
    bool ringsPausedAt(std::uint64_t height) const { return parameterAt(Param::RingsPaused, height) != 0; }
    struct StoreBytes { std::uint64_t blocks{0}, rings{0}, rows{0}; };
    StoreBytes storeBytes() const;  // file sizes, for measurement (zero without persistence)

    // A3.2 N3 (F9): the mempool is revalidated after every decision. Submissions that no longer apply
    // (anchored to an old tip, stale nonces, ranges behind the accepted frontier, reveals that no longer
    // match, transfers a voted fee, output or memo limit now refuses, more than [8] waiting) are dropped and
    // counted here; included ones are not counted. Statistics of this process, not state.
    struct MempoolDrops {
        std::uint64_t ranges{0}, primes{0}, transfers{0}, governance{0}, ring_commits{0}, ring_payees{0},
            ring_reveals{0}, ring_works{0}, notes{0}, banks{0}, puzzles{0}, cash{0};
        std::uint64_t total() const {
            return ranges + primes + transfers + governance + ring_commits + ring_payees + ring_reveals + ring_works + notes +
                   banks + puzzles + cash;
        }
    };
    const MempoolDrops& mempoolDrops() const { return drops_; }
    // sha3 of the canonical encoding of every queued submission (the hash SUBMISSION_RESULT names).
    std::set<Hash256> mempoolHashes() const;
    std::size_t mempoolCount() const {
        return pending_.size() + pending_primes_.size() + pending_transfers_.size() + pending_governance_.size() +
               pendingRingCount() + pending_works_.size() + pending_notes_.size() +
               pending_banks_.size() + pending_puzzles_.size() + pending_cash_.size();
    }

    // M2 Notes, part 1 (engine_notes.cpp). Submission checks form, signatures, fee minimum and that the
    // nonce is ahead; the nonce order, balances and the note are checked at inclusion. At most [8] waiting
    // and [8] in a block, as transfers. Applied after the ring payees.
    bool submitNote(const NoteTx& note, std::string& error);
    const NoteTable& notes() const { return notes_; }  // the open notes (state)
    std::size_t pendingNoteCount() const { return pending_notes_.size(); }

    // M3 banks, part 1 (engine_banks.cpp). As notes: form and signatures at submission, nonce, balances
    // and the bank table at inclusion; at most [8] waiting.
    bool submitBank(const BankTx& tx, std::string& error);
    const BankTable& banks() const { return banks_; }  // the banks and pending redemptions (state)
    std::size_t pendingBankCount() const { return pending_banks_.size(); }

    // Puzzles, part 1 (engine_puzzles.cpp). Commits: form, signature, fee and nonce ahead at submission;
    // reveals: form only. State checks at inclusion. At most [8] waiting.
    bool submitPuzzle(const PuzzleTx& tx, std::string& error);
    const PuzzleTable& puzzles() const { return puzzles_; }
    std::size_t pendingPuzzleCount() const { return pending_puzzles_.size(); }

    // Cash step 3 (engine_cash.cpp). A buy: form, signature and nonce ahead at submission (at most [8]
    // waiting). A spend: its proof (kept by hash), the cheap checks first, then our verifier within a
    // budget of 4 a second for all clients together; at most 64 waiting, one per nullifier.
    bool submitCash(const CashTx& tx, const Bytes& proof, std::string& error);
    const std::map<std::uint32_t, CashRole>& cashSeries() const { return cash_series_; }
    const std::map<CashKindId, CashKindState>& cashKinds() const { return cash_kinds_; }
    bool cashNullifierSpent(const cash::Digest& nullifier) const;
    struct CashClaimRecord {                                 // the claim that holds a note now
        std::uint64_t sealed{0}, order{0};                    // its seal's block, and its place among all seals
        std::uint64_t place{0};                               // its place among the kind's claims
        Address payee;
        cash::Digest nullifier{};
        bool paid{false};
    };
    std::optional<CashClaimRecord> cashClaim(const CashKindId& kind, std::uint64_t leaf) const;
    std::vector<cash::Digest> cashLeaves(const CashKindId& kind, std::uint64_t from, std::size_t max) const;
    std::uint64_t cashVerifierDisagreements() const { return cash_cache_->disagreements; }  // since start; expected 0
    std::uint64_t cashPlonky3Failures() const { return cash_cache_->plonky3_failures; }      // since start; expected 0
    std::size_t pendingCashCount() const { return pending_cash_.size(); }
    // The proofs travel beside the block (the cash sidecar): kept here by hash, not state.
    void addCashProof(const Bytes& proof);
    std::optional<Bytes> cashProof(const Hash256& proof_hash) const;
    Hash256 cashRoot() const;  // privacy_root: zero until a cash series is open

    // Key registry: each key is stored once (in the block where it is first accepted).
    bool hasKey(const Address& address) const;  // a registered key (state store: accounts)

    // B3.8: dry runs (checkRingBatch, buildPrimeContents, checkPrimeValue) run on this engine with
    // undo logs and are rolled back, instead of on a copy of the whole engine (B3.7 problem 1). Tests
    // may switch back to the copy, to compare the two paths.
    void useCopyDryRunsForTesting(bool on) { copy_dry_runs_ = on; }
    void useWorkCacheForTesting(bool on) { work_cache_on_ = on; }  // B3.8: off = every check in full
    // A3.2 N2: the room for a ring-batch value (normally [72] minus kValueMessageOverhead) for tests,
    // which cannot fill 1 MB with works cheaply; 0 = from the parameter.
    void setRingValueLimitForTesting(std::size_t bytes) { ring_value_limit_for_testing_ = bytes; }
    std::size_t ringValueLimit(std::uint64_t height) const;
    Bytes stateEncoding() const { return encodeState(); }
    // State store `verify` (design section 5; LMDB has no checksums): every tree recomputed from its records,
    // the derived tables checked against them, and the state root against the tip block's header.
    bool verifyState(std::string& error, bool block_file = false) const;  // block_file: also every frame of blocks.dat  // the snapshot encoding (tests compare it)
    // Design section 10, the start check (constant time): the state root, from the stored tops of the four
    // trees and the light state, against the tip block's header.
    bool verifyTip(std::string& error) const;
    // Design section 10, the background scrub: checks the committed state and the block file for about
    // budget_ms, continuing where the previous call stopped. A pass covers every record (against its leaf
    // and the index tables), every tree node (against its children) and every block frame (against its
    // checksum). False: damage found (error says what and where). pass_done: a pass ended in this call.
    // A persistent engine keeps its position in the store's Meta table (outside the state root), written
    // with the next block, so a restart continues the pass.
    struct ScrubPosition {
        std::uint8_t phase{0};  // 0-5 ledger tables, 6 accounts, 7-10 tree nodes, 11 block frames
        Bytes key;              // records: the next key (empty: the table's start)
        std::uint8_t level{0};  // tree nodes: the children's level and the parent index
        std::uint64_t index{0}; // tree nodes: the parent index; block frames: the next frame
        std::uint64_t passes{0};
    };
    bool scrubStep(std::uint64_t budget_ms, bool& pass_done, std::string& error);
    const ScrubPosition& scrubPosition() const { return scrub_; }

    // A3.2 N4: catch-up by block files. The stored encodings of height h (from the Store; false without
    // persistence or past the tip): its block, and the ring batch applied before it, if any.
    bool storedHeight(std::uint64_t h, Bytes& block, std::optional<Bytes>& ring_batch, std::string& error) const;
    // A height fetched by catch-up, whose header the caller has bound to a certificate (its seal, or the
    // hash chain to a later sealed height): the ring batch (as a certified batch, the hashes of the works
    // its groups name) and the block (as in a replay: every range and divisor, key, transfer, the rewards
    // and the header with its state root) are checked together in a dry run, and only then applied and
    // persisted. A batch identical to the one already applied for this height (a reopened store holds the
    // batch of its open block) is not applied again; a different one, or none where one was applied, is
    // refused as a conflict (`conflict` set).
    bool applyFetchedHeight(const std::optional<RingBatch>& batch, const Block& block, std::string& error,
                            bool* conflict = nullptr);

    // Rebuild from genesis and verify every block again; the result must match bit for bit.
    static std::optional<Engine> replay(const Policy& policy, const Genesis& genesis,
                                        const std::vector<Block>& blocks, std::string& error);
    static std::optional<Engine> replay(const Policy& policy, const std::vector<Block>& blocks, std::string& error) {
        return replay(policy, Genesis{}, blocks, error);
    }
    // B3.5: replay from the two files: before main block h, the ring batch with open height h.
    static std::optional<Engine> replay(const Policy& policy, const Genesis& genesis, const std::vector<Block>& blocks,
                                        const std::vector<RingBatch>& batches, std::string& error);

    // T1a: called after each height open() replays from the store (the ring batch applied before the block,
    // if any, then the block), with the engine at that height, so a follower's index can take the heights it
    // lacks from the replay the opening does anyway. Local: it sees the engine, changes nothing; false stops
    // the opening with `error`.
    using ReplayObserver = std::function<bool(const Engine& engine, const Block& block, const std::optional<RingBatch>& batch,
                                              std::string& error)>;
    // D19: open (or create) a persistent chain in `directory`: load the latest snapshot and
    // replay the blocks after it. Refuses to open on corruption or a policy/genesis mismatch.
    // `replayed` (T1a, optional): see ReplayObserver.
    static std::optional<Engine> open(const std::string& directory, const Policy& policy, const Genesis& genesis,
                                      std::string& error, const ReplayObserver& replayed = {});

private:
    struct Pending {
        std::uint64_t arrival;
        RangeSubmission range;
        Hash256 hash;
    };

    bool checkSigned(const Bytes& payload, const Address& provider, const Bytes& key, const Bytes& signature,
                     std::string& error) const;
    bool checkPrimeArithmetic(const Integer& prime, const Integer& witness, const std::vector<Integer>& factors,
                              const std::vector<PrattStep>& steps, std::string& error) const;
    // Curve work (docs/curve-work.md) of the closing prime for height_ + 1: [100] items under the miner's
    // curve seed, in the height's field of [99] bits. Called only for a submission about to be used (the
    // proposer's pick, a proposed or decided value), never on arrival. Results are kept per tip, so the
    // same items are checked once however many times the value is looked at.
    bool checkCurveWork(const Address& provider, const std::vector<curvework::Item>& items, std::string& error) const;
    bool checkTransferForm(const Transfer& t, std::string& error) const;
    bool applyTransfer(const Transfer& t, std::string& error);  // state checks, then apply
    bool registerKey(const Address& address, const Bytes& key, std::string& error);
    // Bank drill fix 1: a transaction included as refused pays its fee and uses its nonce, nothing else.
    // Every check comes first; false (nothing changed) if the nonce is not the next one, the address is
    // arrested, or the fee holding cannot pay.
    bool chargeRefusal(const Address& who, std::uint64_t nonce, const Bytes& public_key, const AssetId& fee_asset,
                       const Amount& fee, const Hash256& item, std::string& error);
    std::vector<std::pair<Hash256, std::string>> last_refusals_;  // the last block's: item hash, reason
    std::optional<Block> closeAccepted(const AcceptedPrime& prime, const PrimeContents& contents, bool strict,
                                       std::string& error);
    // B3.4 (engine_rings.cpp), all for the block being sealed (height_ + 1).
    bool checkRingCommitForm(const RingCommit& c, std::string& error) const;
    std::size_t ringPlaces(std::uint64_t h) const;                     // B3.8: rings + live commits
    bool openRingsFull(std::uint64_t h, std::string& error) const;     // parameter 66 reached at h
    bool applyRingCommit(const RingCommit& c, std::uint64_t index, std::string& error);
    bool checkRingPayeeForm(const RingPayee& p, std::string& error) const;
    bool applyRingPayee(const RingPayee& p, std::string& error);
    const OpenCommit* matchReveal(const RingReveal& v, std::uint64_t height, std::string& error) const;
    bool applyRingReveal(const RingReveal& v, std::string& error);  // false: unmatched (not includable)
    void expireCommits();  // B3.6: blocks under a pause of all rings do not count toward the window
    void openRings();
    void ringStep(std::uint64_t height);  // starts the ring outcomes of block `height` (not state)
    bool checkReveals(const std::vector<RingReveal>& reveals, std::string& error) const;
    bool chainPrime(const Integer& n) const;  // the PrimeOracle for certificates (exact, R3)
    // B3.5 (engine_mining.cpp).
    struct PendingWork {
        std::uint64_t arrival{0};
        RingWork work;
        Hash256 hash{};
        std::uint64_t ring{0};
        std::vector<Integer> starts;  // of each segment
        std::vector<Integer> lasts;   // the last row of each segment
    };
    SegmentLimits segmentLimitsAt(std::uint64_t height) const;
    Integer nextChainPrime(const Integer& q) const;  // 2 for q = 0; 0 if not on chain yet
    std::vector<Integer> chainPrimesFrom(const Integer& start, std::size_t n) const;
    bool checkSegments(const RingEntry& ring, const std::vector<Segment>& segments, const Integer& start,
                       const SegmentLimits& limits, std::vector<Integer>& lasts, std::string& error) const;
    bool checkRingWork(const RingWork& work, PendingWork& out, std::string& error) const;
    // B3.8 (b3.7-measurements.md problem 5): a work is checked in full once. The hashes of works that
    // passed are remembered with what the check found and the limits it used; a later check of the
    // same signed work under the same limits takes the result from here (not state, never encoded).
    struct WorkCheckLimits {
        u128 paid{0}, inert{0}, generator{0}, per_signature{0}, message{0};
        bool operator==(const WorkCheckLimits&) const = default;
    };
    struct CheckedWork {
        WorkCheckLimits limits;
        std::uint64_t ring{0};
        std::vector<Integer> starts, lasts;
    };
    struct WorkCache {
        static constexpr std::size_t kMax = kWorkCacheMax;  // entries; the oldest is dropped first
        std::map<Hash256, CheckedWork> entries;
        std::vector<Hash256> order;  // insertion order (a ring buffer would do; kMax is small)
        void put(const Hash256& h, CheckedWork c);
        void drop(const Hash256& h);
    };
    WorkCheckLimits workCheckLimits(std::uint64_t height) const;
    // Verified; replay too. B3.8: segments_checked = every group was matched to a signed work whose
    // segments were checked in full at these positions under the limits in force (applyDecidedRingBatch),
    // so the segment check is not repeated (the rows are still built from the chain's primes).
    bool applyRingBatch(const RingBatch& batch, bool append, std::string& error, bool segments_checked = false);
    bool checkNoteForm(const NoteTx& n, std::string& error) const;  // M2
    bool checkNoteState(const NoteTx& n, std::uint64_t h, std::string& error) const;
    void reportPayeeMove(std::uint64_t ring, const Address& to);  // T1a: before a payee change at h
    void notePaid(const Hash256& id, std::uint64_t h);              // after a note's paid amount grew
    void setRingPayee(std::uint64_t ring, std::uint64_t h, const Address& payee, const char* what);
    void accountLienStep();                                          // account liens: the end-of-block sweep
    void auctionStep();                                              // ring mortgages: auctions ending in this block
    void restoreLenders(std::uint64_t h);                            // ring mortgages, part 2: income back to the owner
    void moveEscrow(const std::vector<NoteMoney>& cash, const Address& to, Amount limit, const Hash256& item,
                    std::vector<NoteMoney>* rest);                   // up to `limit` of `cash` from the auction escrow
    void updateDiversions(std::uint64_t h, const std::set<std::uint64_t>& rings, bool start);
    std::string arrestText(const Address& a) const;
    static bool noteStateOpen(const NoteTx& n, const std::vector<NoteTx>& waiting);
    bool applyNote(const NoteTx& n, std::string& error);
    void restoreOwner(std::uint64_t ring, const Address& owner, std::uint64_t h);  // ring mortgages
    bool checkMoneyForm(const std::vector<NoteMoney>& money, std::string& error) const;  // M3
    bool checkBankForm(const BankTx& b, std::string& error) const;
    bool applyBank(const BankTx& b, std::string& error);
    bool isOperations(const Hash256& bank, const Address& a) const;
    bool checkDeposits(const Transfer& t, std::string& error) const;  // a transfer's outputs to deposit addresses
    void creditDeposits(const Transfer& t);
    void settleOverdueRedemptions();  // once per main block, after its transactions
    void unfreezeIfClear(const Hash256& bank);       // part 2: unfreeze a frozen bank with nothing overdue
    Amount reserveHeld(const Hash256& bank) const;  // main-chain primes in its reserve account, together
    Amount mainHeld(const Address& a) const;        // main-chain primes an address holds, together (its holdings)
    // Payments in pieces (2026-12-27): how many pieces `amount` takes from these addresses, in this order, the
    // largest first (counted to `most` + 1); and whether a bank transaction's payment may be made now: true, or false
    // with waits_ set (not in this block), or false for good (more than a block takes, and it may not be split).
    std::size_t piecesFor(const std::vector<Address>& from, const Amount& amount, std::size_t most) const;
    bool admitPayment(const std::vector<Address>& from, const Amount& amount, bool may_split, std::string& error);
    std::vector<Address> operationsOf(const Hash256& bank) const;  // in role order, without arrested ones
    void returnSurplus();  // what a repaid Fed loan's address still holds goes to its bank
    // The waiting lists that pay fees (engine_queue.cpp): the best fee per piece first; a full list makes room for it.
public:
    struct FeeRate {
        u128 fee{0};
        u128 pieces{1};
    };
private:
    template <class T> static FeeRate feeRate(const T& t);
    template <class T> static std::vector<T> byFee(const std::vector<T>& list);
    static std::size_t piecesOf(const Transfer& t);
    static std::size_t piecesOf(const RingCommit& c);
    static std::size_t piecesOf(const RingPayee& p);
    static std::size_t piecesOf(const NoteTx& n);
    static std::size_t piecesOf(const BankTx& b);
    static std::size_t piecesOf(const PuzzleTx& z);
    static std::size_t piecesOf(const CashTx& c);
    // The least fee of a transaction: [5] for each piece (2026-12-27).
    template <class T>
    Amount leastFee(const T& t) const { return Amount::fromRaw(parameter(Param::MinFee) * piecesOf(t)); }
    std::size_t piecesPerBlock(bool transfers) const;  // [98]: of the transfers, or of each other list
    // Moves up to `amount` of main-chain primes from `from` to `to`, piece by piece (the largest first, from
    // its holdings); returns what moved.
    // `rings`: after the main-chain primes also the ring primes, at face value (as in account-lien sweeps).
    // `pieces`: what the block has left, reduced by what this takes; cut: it stopped there with more to move.
    struct Moved {
        Amount amount;
        bool cut{false};
    };
    Moved moveMain(const Address& from, const Address& to, const Amount& amount, const Hash256& item, std::size_t& pieces,
                   bool rings = false);
    // Bank drill fix 5: whether the bank's operations addresses (not arrested) hold amount + fee together,
    // and the move of `amount` from them, in role order, to `to` (settlements, Fed repayments).
    bool operationsCover(const Hash256& bank, const Amount& amount, const Amount& fee) const;
    Moved payFromOperations(const Hash256& bank, const Address& to, const Amount& amount, const Hash256& item, std::size_t& pieces);
    Amount reserveRequired(const Hash256& bank, const Amount& owed_redemptions) const;  // rho of deposits plus unpaid redemptions
    void defaultFedLoans();           // part 2, in bankStep: Fed loans past their deadline
    Amount fedFree() const;           // what the Fed fund holds and has not promised (BankTable::payouts)
    void payValidators();             // at the end of an epoch: promises each validator that did its work its pay
    void payFedPromises();            // after the openings are funded: the oldest promise first, with the pieces left
    void closeFedLoan(const Hash256& id);  // paid in full: what the Fed still holds for it goes back to the bank
    void bankStep();                  // part 2, after settleOverdueRedemptions: activation, rates, interest
    // The FX desk: would the bank's net open position stay within parameter 71 (or the caps 75/76 before a
    // currency has a price) after it buys (or sells) `amount` of the currency? Reducing it is always allowed.
    bool fxWithinLimit(const Hash256& bank, std::uint64_t currency, bool bank_buys, const Amount& amount, std::string& error) const;
    void fxSample(const Hash256& bank, const Address& customer, std::uint64_t currency, const Amount& primes, const Amount& other);
    void fxStep();                    // after bankStep: locked FX trades past their deadline or dispute window
    bool checkGovernanceForm(const GovernanceTx& tx, std::string& error) const;
    bool applyGovernance(const GovernanceTx& tx, std::string& error);
    bool isScheduled(const Hash256& proposal_id) const;
    bool checkDoubleVote(const GovernanceTx& tx, std::string& error) const;
    void applyDoubleVote(const Hash256& key);
    bool checkPauseProposal(const GovernanceProposal& p, std::string& error) const;  // B3.6
    void activateScheduled(std::uint64_t height);  // changes effective at `height` take effect now
    Hash256 governanceDigest() const;
    Engine scratch() const;                          // detached copy for dry runs (no store): the old path
    // B3.8: runs f on this engine with the journals active, then restores the engine exactly (also
    // when f throws); with useCopyDryRunsForTesting, on scratch() instead.
    bool dryRun(const std::function<bool(Engine&)>& f) const;
    void addChainPrime(const Integer& p);
    // T1a: records a balance change of the height being applied (only with Policy::report_changes; a zero
    // amount is not recorded). Called before the ledger moves the balance; `fresh_asset`: the asset did
    // not exist before (a ring award), so the balance before is zero.
    void noteChange(BalanceChange::Kind kind, const Address& address, const AssetId& asset, bool negative,
                    const Amount& amount, const Hash256& item = Hash256{}, const Integer& start = Integer(0),
                    const Integer& end = Integer(0), bool fresh_asset = false);
    void setNonce(const Address& address, std::uint64_t n);
    static AcceptedPrime acceptedFrom(const PrimeSubmission& prime);
    bool applyBlock(const Block& block, std::string& error);  // one verified replay step
    bool checkDivisors(const Integer& start, const Integer& end, const std::vector<Integer>& divisors,
                       std::string& error) const;
    void applyAccepted(const AcceptedRange& range);
    void distributePools();
    Hash256 validatorEpochDigest() const;
    Bytes encodeState() const;   // the light state (the rest is in the state store)
    bool decodeState(const Bytes& data, std::string& error);
    // State store: at the end of every sealed block, the light state goes into the store's Meta table and
    // the open block's changes are committed in one transaction (persistent views only; a no-op in a dry
    // run or a read-only copy). Memory views just fold their changes.
    void commitState();
    bool persistent_state_{false};
    ScrubPosition scrub_;
    Block sealBlock(const Integer& prime, const std::optional<AcceptedPrime>& accepted, const Bytes& signers = {});

    Policy policy_;
    // Curve work results for the current tip: the height's field prime and each checked set of items.
    // Shared by the copies a dry run makes; a result depends only on its key, so sharing it is safe.
    struct CurveMemo {
        Hash256 tip{};
        u128 bits{0};
        Integer q;
        std::map<Hash256, std::string> results;  // key -> "" (passed) or the reason refused
        std::uint64_t checks{0};                 // item sets actually checked (for tests)
    };
    std::shared_ptr<CurveMemo> curve_memo_ = std::make_shared<CurveMemo>();
    std::vector<ValidatorRecord> validators_;
    std::map<Hash256, std::uint64_t> banned_;  // consensus-key hash -> the block that proved its double vote; for good
    std::uint64_t height_{0};
    Integer chain_frontier_;
    Integer accepted_frontier_;
    Hash256 tip_{};
    std::vector<Block> blocks_;
    std::vector<AcceptedRange> open_ranges_;
    std::vector<Pending> pending_;
    std::vector<Transfer> pending_transfers_;
    std::vector<Transfer> included_transfers_;              // applied for the block being closed
    std::vector<PrimeSubmission> pending_primes_;
    std::vector<GovernanceTx> pending_governance_;
    MempoolDrops drops_;  // A3.2 N3 (F9), statistics
    // Admission to the waiting lists (memory audit 2026-12-17; the validators' own policy, not a block rule):
    // per sender at most kMaxWaitingPerSender items and nonces at most kMaxNonceAhead past the chain's; per
    // list at most kMaxWaitingBytes; an item still waiting after kMaxWaitingBlocks is dropped. Rebuilt after
    // every block from the lists themselves (rebuildWaiting).
    enum WaitingList : std::size_t { kWaitTransfers, kWaitGovernance, kWaitCommits, kWaitPayees, kWaitNotes, kWaitBanks, kWaitPuzzles, kWaitCash, kWaitLists };
    std::map<Hash256, std::uint64_t> waiting_since_;      // item hash -> the height when it arrived
    std::map<std::string, std::size_t> waiting_by_;       // sender (or "key:" + a governance signer) -> items waiting
    std::array<std::size_t, kWaitLists> waiting_bytes_{}; // encoded bytes per list
    std::array<std::optional<FeeRate>, kWaitLists> waiting_floor_{};  // of a full list: the least any in it is worth
    template <class T>
    bool roomFor(std::vector<T>& list, WaitingList which, std::uint64_t& dropped, const T& t, bool evict, std::string& error);
    bool admitWaiting(WaitingList list, const std::string& who, std::optional<std::uint64_t> nonce, const Bytes& encoded,
                      std::string& error, const std::function<bool()>& room = {});  // room: roomFor, instead of the byte limit
    void rebuildWaiting();
    bool canPay(const Address& who, const Integer& asset, const Amount& amount) const;
    std::vector<GovernanceTx> included_governance_;
    struct Tally {
        GovernanceProposal proposal;
        std::set<Hash256> voters;                             // sha3 of voters' consensus keys
    };
    std::map<Hash256, Tally> tallies_;                        // proposal id -> votes so far
    struct Ready {
        std::uint64_t height{0};  // where the "ready" message was included
        std::uint64_t expiry{0};    // the proposal's expiry and sequence: the entry is pruned once the
        std::uint64_t sequence{0};  // proposal can no longer pass and is not scheduled
    };
    bool readyDead(const Hash256& id, std::uint64_t expiry, std::uint64_t sequence, std::uint64_t height) const;
    std::map<Hash256, Ready> ready_;                          // proposal id -> ready message
    std::vector<std::pair<std::uint64_t, GovernanceProposal>> scheduled_;  // (effective height, proposal)
    ParameterTable params_;                                   // D20, with history
    std::uint64_t last_sequence_{0};
    Hash256 genesis_digest_{};
    std::uint64_t arrivals_{0};
    AssetLedger ledger_;                                      // balances with history, fee pool (B3.3)
    RingRegistry registry_;                                   // ring records and open commits (B3.4)
    std::vector<RingOutcome> ring_outcomes_;                  // of the block being sealed (not state)
    std::vector<RingCommit> pending_ring_commits_, included_ring_commits_;
    std::vector<RingPayee> pending_ring_payees_, included_ring_payees_;
    std::vector<RingReveal> pending_ring_reveals_;
    std::vector<NoteTx> pending_notes_, included_notes_;     // M2
    std::vector<AssetId> batch_assets_;  // T1a: the ring primes the batch at last_ring_batch_ recorded (when reporting)
    NoteTable notes_;                                         // M2: open notes (state; a light member, copied by dry runs)
    std::vector<BankTx> pending_banks_, included_banks_;     // M3
    std::vector<RefusalMark> included_refused_;                  // bank drill fix 1: the block's refusal marks
    BankTable banks_;                                         // M3: banks and pending redemptions (state; light, as notes_)
    LienTable liens_;                                         // ring mortgages: pledged rings (state; light, as notes_)
    std::set<Hash256> account_liens_;                         // account liens: notes that carry one (state; light)
    DiversionTable diverted_;                                 // account liens: rings whose income goes to a creditor (state; light)
    AuctionTable auctions_;                                   // ring mortgages: rings at auction (state; light)
    std::set<std::uint64_t> auction_liens_;                   // rings pledged by a version 3 issue: part 2 rules (state; light)
    std::vector<PuzzleTx> pending_puzzles_, included_puzzles_; // puzzles part 1
    PuzzleTable puzzles_;                                     // puzzles part 1 (state; light, as notes_)
    // Cash step 3 (engine_cash.cpp). The series and kinds are light state; leaves, nullifiers and vault
    // lots are state store tables.
    std::map<std::uint32_t, CashRole> cash_series_;
    std::map<CashKindId, CashKindState> cash_kinds_;
    std::vector<CashTx> pending_cash_, included_cash_;
    struct CashCache {                                        // not state; shared by dry-run copies (a cache)
        std::map<Hash256, Bytes> proofs;                      // by sha3 of the proof
        std::set<Hash256> verified;                           // spends (cashTxId) whose proof our verifier accepted
        std::uint64_t disagreements{0};                       // proofs our verifier accepted and Plonky3's refused
        std::uint64_t plonky3_failures{0};                    // proofs our verifier accepted and Plonky3's failed on
        std::map<Hash256, std::uint64_t> seen, included;      // proof hash -> height it arrived, height of its block
        struct { double tokens{4.0}, at{0.0}; } bucket;       // the verification budget
    };
    std::shared_ptr<CashCache> cash_cache_ = std::make_shared<CashCache>();
    std::uint64_t cash_seals_{0};                             // seals taken so far (state once a kind is closed)
    Hash256 cash_seals_chain_{};                              // h = sha3(h || seal), over all of them
    struct { std::size_t leaves{0}, spends{0}, refreshes{0}, seal_txs{0}, claims{0}; } cash_block_;  // the open block's use of the cash limits
    bool cash_trust_proofs_{false};                           // replaying certified blocks: proofs not needed (audit finding 3)
    friend struct CashTestAccess;                             // next_tests.cpp: cases no honest proof can reach
    bool checkCashBuyer(const Address& buyer, std::string& error) const;
    bool checkCashForm(const CashTx& tx, std::string& error) const;
    bool checkCashSpendState(const CashTx& tx, std::string& error) const;
    bool cashProofAccepted(const CashTx& tx, std::string& error) const;
    bool checkCashProposal(const GovernanceProposal& p, std::string& error) const;
    void activateCashProposal(const GovernanceProposal& p, std::uint64_t height);
    bool checkCashSealer(const CashTx& tx, std::string& error) const;
    // Whether the claim holds in the next block; `record` gets what it would write.
    bool checkCashClaim(const CashTx& tx, CashClaimRecord* record, std::string& error) const;
    void cashClaimStep();                                    // sets shares, pays claims, ends closings (bounded work)
    bool applyCash(const CashTx& tx, std::string& error);
    void cashBegin();
    void cashStep();
    void addCashLot(CashKindState& k, const CashKindId& id, const NoteMoney& m);
    void addCashLeaf(CashKindState& k, const CashKindId& id, const cash::Digest& leaf);
    void payFromVault(CashKindState& k, const CashKindId& id, const Address& to, const Amount& amount, const Hash256& item);
    std::optional<Amount> cashOutstanding(const CashKindId* only) const;
    void pruneCashProofs(const Block& sealed);              // after each sealed block (not in dry runs)
    void encodeCash(Writer& w) const;
    bool decodeCash(Reader& r, std::string& error);
    bool checkPuzzleForm(const PuzzleTx& tx, std::string& error) const;
    bool checkPuzzleProposal(const GovernanceProposal& p, std::string& error) const;
    bool applyPuzzle(const PuzzleTx& tx, std::uint64_t index, std::string& error);
    void fundPuzzles();                                       // start of the puzzle section: openings are promised their prize
    void drawPuzzleTarget(const Hash256& id, Puzzle& z) const;  // from the block just sealed
    bool emptyVault(const Hash256& id, const Puzzle& z, const Address& to);
    void puzzleStep();                                        // end of the puzzle section: settle, expire, close
    void encodePuzzles(Writer& w) const;
    bool decodePuzzles(Reader& r, std::string& error);
    Hash256 puzzlesRoot() const;
    // Of the open block (not state): pieces left for payments of bank transactions and of the chain's own steps; the
    // last bank transaction must wait; and the block before stopped a step at its limit (BankTable::behind).
    std::size_t tx_pieces_{0}, step_pieces_{0};
    bool waits_{false}, again_{false};
    std::set<Hash256> reserve_moved_;                         // M3: banks that moved primes into their reserve in the open block (not state)
    // M2: financeRoot(notes_), recomputed only after the notes change (stateRoot and the header use it).
    // Not state. Before main net: make the table a journaled heavy member (b3.7 problem 1) and its root incremental.
    mutable std::optional<Hash256> finance_root_cache_;
    void encodeAuctions(Writer& w) const {
        w.varint(auction_liens_.size());
        for (const auto ring : auction_liens_) w.varint(ring);
        w.varint(auctions_.size());
        for (const auto& [ring, x] : auctions_) {
            w.varint(ring);
            w.hash(x.note);
            w.text(x.lender);
            w.text(x.owner);
            w.amount(x.debt);
            w.varint(x.end);
            w.text(x.best);
            w.amount(x.best_amount);
            w.varint(x.cash.size());
            for (const auto& m : x.cash) {
                w.integer(m.asset);
                w.amount(m.amount);
            }
        }
    }
    Hash256 cachedFinanceRoot() const {
        if (!finance_root_cache_) {
            finance_root_cache_ = financeRoot(notes_, banks_);
            if (!liens_.empty()) {  // ring mortgages: absent, the root is unchanged
                Writer w;
                w.text("primechain-next/finance-liens");
                w.hash(*finance_root_cache_);
                w.varint(liens_.size());
                for (const auto& [ring, l] : liens_) {
                    w.varint(ring);
                    w.hash(l.note);
                    w.varint(l.grace);
                    w.text(l.owner);
                }
                finance_root_cache_ = sha3(w.data());
            }
            if (!account_liens_.empty() || !diverted_.empty()) {  // account liens: absent, the root is unchanged
                Writer w;
                w.text("primechain-next/finance-account-liens");
                w.hash(*finance_root_cache_);
                w.varint(account_liens_.size());
                for (const auto& id : account_liens_) w.hash(id);
                w.varint(diverted_.size());
                for (const auto& [ring, d] : diverted_) {
                    w.varint(ring);
                    w.hash(d.note);
                    w.text(d.owner);
                }
                finance_root_cache_ = sha3(w.data());
            }
            if (!auctions_.empty() || !auction_liens_.empty()) {  // ring mortgages, part 2: absent, the root is unchanged
                Writer w;
                w.text("primechain-next/finance-auctions");
                w.hash(*finance_root_cache_);
                encodeAuctions(w);
                finance_root_cache_ = sha3(w.data());
            }
        }
        return *finance_root_cache_;
    }
    Hash256 open_batch_hash_{};                               // B3.6: the ring batch of the open block (zero: none)
    std::uint64_t outcomes_height_{0};                        // the block lastRingOutcomes() describes
    std::vector<BalanceChange> changes_;                      // T1a: of height changes_height_ (not state)
    MoneyCause cause_{MoneyCause::None};                      // history labels: the cause noteChange records
    // Sets the cause of the changes noted while it lives (nested scopes restore the outer one).
    struct Cause {
        Engine& e;
        MoneyCause outer;
        Cause(Engine& engine, MoneyCause c) : e(engine), outer(engine.cause_) { e.cause_ = c; }
        ~Cause() { e.cause_ = outer; }
        Cause(const Cause&) = delete;
        Cause& operator=(const Cause&) = delete;
    };
    std::uint64_t changes_height_{0};
    std::map<std::pair<AssetId, Address>, Amount> changes_before_;
    // State store: the chain primes, balances and pools are in ledger_.state(); the accounts (keys and
    // nonces) too, as the accounts tree (docs/state-store-design.md).
    std::optional<Bytes> keyOf(const Address& address) const;
    std::vector<KeyRecord> new_keys_;                         // registered since the last block
    std::vector<PendingWork> pending_works_;                  // B3.5: queued RING_WORK messages
    mutable WorkCache checked_works_;                         // B3.8: works checked in full (not state)
    mutable std::uint64_t full_work_checks_{0};
    std::uint64_t arrivals_works_{0};
    std::vector<RingBatch> ring_batches_;                     // applied (since the snapshot when opened)
    std::uint64_t last_ring_batch_{0};                        // open height of the last ring batch (state)
    bool persist_rows_{false};                                // write rows to the store's row index
    std::shared_ptr<Store> store_;                            // set by open(); copies share it

    // B3.8 dry runs. The members that grow with the history (or the mempool of works) are "heavy":
    // they are moved aside while the rest of the engine is copied as a savepoint, and are journaled
    // (or only appended to, or left alone) during the dry run.
    struct Heavy {
        std::vector<Block> blocks;
        std::vector<RingBatch> ring_batches;
        AssetLedger ledger;
        RingRegistry registry;
        std::vector<PendingWork> pending_works;
        WorkCache checked_works;
        std::uint64_t full_work_checks{0};
    };
    void swapHeavy(Heavy& h);
    bool copy_dry_runs_{false};
    bool work_cache_on_{true};
    std::size_t ring_value_limit_for_testing_{0};
};

}  // namespace primechain::next
