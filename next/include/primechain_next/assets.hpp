#pragma once
// B3.3: assets and awards. Specification: docs/rings-design.md (R8, R11, R13),
// docs/ring-records.md (sections 1 and 4), docs/b3-plan.md (item 5: main-chain balances also
// keep a history, so one rule serves all assets). Reference model:
// experiments/nested_rings/spend_test.py.
//
// - An asset is (ring number, q, i); main-chain prime p is (0, p, 0).
// - Ring awards are computed from the rows, never written (R13):
//       owned(X, a, t) = due(X, a) + net transfers of X by a up to the end of block t
//       due(X, a)      = miner share + founder share + for each prime L below X:
//                        floor(amount(L) * owned(L, a, h - 1) / issued(L))   (h = the row's block)
// - The ledger keeps, per asset and address, a history (block, net). A new entry replaces the
//   last one unless the asset paid something (was below a row) after the last entry's block.
// - Units held by nobody (the fee pool) earn nothing; rounding remainders are never issued.
//
// State store (docs/state-store-design.md): the main-chain primes, the balances (with their R13
// entries), the payout marks and the pools live in a StateView (memory, or LMDB for a validator), with
// the balances and pools as append-only Merkle trees; ring records, rows of the open batch and the
// validator history are small and stay in memory.
//
// Pure state, no signatures, no consensus: the Engine (main chain) and the ring batches (B3.5)
// drive it. Rows of an in-memory ledger live in memory; a ledger with a RowIndex attached (a
// persistent engine, B3.5) keeps them on disk, with only the rows of the batch being applied in
// memory until flushRows().
#include "primechain_next/journal.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/state_store.hpp"
#include "primechain_next/store.hpp"

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace primechain::next {

__extension__ typedef __int128 i128;

struct AssetId {
    std::uint64_t ring{0};  // 0 = main chain; ring numbers follow the order of opening
    Integer q;              // the main-chain prime below
    std::uint32_t i{0};     // 0 = smaller root (or the ramified prime), 1 = larger; 0 on the main chain
    static AssetId main(const Integer& p) { return AssetId{0, p, 0}; }
    bool isMain() const { return ring == 0; }
    std::string str() const;  // "(ring, q, i)"
};
bool operator<(const AssetId& a, const AssetId& b);
bool operator==(const AssetId& a, const AssetId& b);
inline bool operator!=(const AssetId& a, const AssetId& b) { return !(a == b); }
void encode(Writer& w, const AssetId& a);
bool decode(Reader& r, AssetId& a);

// R6, rule 4 of protocol-parameters.md: the terms of a ring are copied from the parameters when
// it opens and never change for that ring. Shares in basis points; the miner gets the rest.
struct RingTerms {
    u128 prime_value{100000};   // [17] value v of a new ring prime; a prime with index e issues e * v (A4)
    u128 upstream_bp{3500};     // [21] owners of the primes below
    u128 founder_bp{1500};      // [22] founder's payee
    u128 kept_bp{5000};         // [23] kept by holders of a ring prime on the way down (R11)
    // [19] rule A4, backlog: a prime above a main-chain prime mined before the ring opened (its
    // main block below the opening block) issues floor(e * v * backlog_bp / 10,000) (B3.5, proposed).
    u128 backlog_bp{1000};
    bool operator==(const RingTerms&) const = default;
};

struct RingRecord {
    std::uint64_t number{0};
    RingTerms terms;
    std::uint64_t opened{0};                                // main block of opening
    std::vector<std::pair<std::uint64_t, Address>> payees;  // (from block, payee); the first is the founder
    bool operator==(const RingRecord&) const = default;
};

// One prime of norm q above q (R12: only f = 1 primes are assets).
struct RowPrime {
    std::uint32_t e{1};          // ramification index
    std::vector<AssetId> below;  // the primes directly below, one per embedding (R11); for a
                                 // quadratic ring just (0, q, 0)
    bool operator==(const RowPrime&) const = default;
};

// A recorded row: ring `ring`, main-chain prime q, decided in (and counting from) main block h.
// primes[i] is the asset (ring, q, i). An inert row has no primes and pays nothing (R9).
struct Row {
    std::uint64_t ring{0};
    Integer q;
    std::uint64_t height{0};
    Address miner;
    std::vector<RowPrime> primes;
    bool operator==(const Row&) const = default;
};

// The recipe of one new ring prime's issuance, computed from its row (R11). Every share is rounded
// down; the remainders and what would reach holders of nobody are never issued.
struct AwardSplit {
    Amount issued;                                  // e * v
    Amount miner, founder;
    std::vector<std::pair<AssetId, Amount>> below;  // amount reaching the holders of each prime below
    Amount validators;                              // the part reaching genesis primes 2 and 3 (D7)
};

enum class SpendRefusal { None, UnknownAsset, Amount, NotEnough, Overflow };
const char* refusalText(SpendRefusal r);

class AssetLedger {
public:
    // --- what exists
    // A main-chain prime recorded in block `height` with its nominal issue (the main reward in
    // force then). Genesis primes 2 and 3 are recorded with 0: they have no holders (D7).
    bool addMainPrime(const Integer& p, std::uint64_t height, const Amount& issued, std::string& error);
    // Called by the Engine when a ring opens and when its payee changes (RING_PAYEE, B3.4).
    bool openRing(std::uint64_t number, const RingTerms& terms, std::uint64_t height, const Address& founder,
                  std::string& error);
    bool setPayee(std::uint64_t ring, std::uint64_t height, const Address& payee, std::string& error);
    // Validators' payout addresses in force from `height` on (sorted; they receive the part of
    // rows that reaches 2 and 3, R11). Call at genesis and on every change of the set.
    void setValidators(std::uint64_t height, std::vector<Address> payouts);
    // Record a decided row in main block h (rows of a block are recorded before its transfers).
    // Checks: the ring is open, q is a main-chain prime, no row yet, every prime below exists,
    // e >= 1, h is not before the current block.
    bool recordRow(const Row& row, std::string& error);

    bool exists(const AssetId& x) const;
    std::optional<Row> row(std::uint64_t ring, const Integer& q) const;
    const RingRecord* ring(std::uint64_t number) const;
    Amount issued(const AssetId& x) const;          // nominal amount (0 if unknown)
    std::optional<AwardSplit> split(const AssetId& x) const;

    // --- balances
    // owned(X, a): now (after the last block applied). ownedAt: at the end of block t.
    Amount owned(const AssetId& x, const Address& a) const;
    Amount ownedAt(const AssetId& x, const Address& a, std::uint64_t t) const;
    Amount due(const AssetId& x, const Address& a) const;  // award from the row (0 for main primes)
    // T1a: every address with a nonzero due(x, a): the row's miner, payee and validators, and the holders
    // of the primes below at the end of the block before the row (for a follower's index).
    std::map<Address, Amount> dues(const AssetId& x) const;
    Amount pool(const AssetId& x) const;                    // validator fee pool, held by nobody
    // Every address with a nonzero balance of x, awards included (for wallets and the awards file).
    std::map<Address, Amount> holders(const AssetId& x) const;
    std::vector<AssetId> assets() const;            // every asset with a row prime or a balance or a pool (a full scan)
    std::vector<AssetId> heldBy(const Address& a) const;  // assets a has balance entries for (in asset order)
    std::vector<AssetId> openPools() const;         // assets with a nonzero fee pool (in asset order)
    bool isMainPrime(const Integer& p) const;
    std::optional<Integer> nextMainPrime(const Integer& after) const;  // the smallest chain prime > after
    std::vector<Integer> mainPrimesFrom(const Integer& start, std::size_t n) const;
    // f(p) for every chain prime p >= start, in increasing order, until f returns false.
    void scanMainPrimes(const Integer& start, const std::function<bool(const Integer&)>& f) const;

    // --- changes in block `height` (never below the last block applied)
    // A transfer's balance part: `debits` (one per asset, the outputs plus the fee of that asset)
    // must be owned by the sender; then credits are paid and the fee goes to the pool.
    struct Credit { AssetId asset; Address receiver; Amount amount; };
    SpendRefusal spend(const Address& sender, const std::vector<std::pair<AssetId, Amount>>& debits,
                       const std::vector<Credit>& credits, const AssetId& fee_asset, const Amount& fee,
                       std::uint64_t height);
    void credit(const AssetId& x, const Address& a, const Amount& amount, std::uint64_t height);  // new main units
    // B3.4: units leave `a` and are held by nobody (a ring deposit); credit() returns them.
    SpendRefusal debit(const AssetId& x, const Address& a, const Amount& amount, std::uint64_t height);
    void creditPool(const AssetId& x, const Amount& amount);
    // D17: the pool of every asset to `payouts` in equal shares, the remainder one unit each to
    // the first ones. Returns the assets touched. No payouts: the pool keeps accumulating.
    std::vector<AssetId> distributePool(const std::vector<Address>& payouts, std::uint64_t height);
    // T1a: what distributePool(payouts, ...) would credit now, changing nothing (for a follower's index).
    std::vector<Credit> poolPayouts(const std::vector<Address>& payouts) const;

    // --- rows on disk (B3.5)
    // Attach the on-disk row index. Rows already in the index count only up to rowsHeight() (later
    // ones are left from an interrupted run and are written again by the replay).
    void attachRowIndex(std::shared_ptr<RowIndex> index);
    bool hasRowIndex() const { return index_ != nullptr; }
    // Write the rows recorded since the last flush to the index (synced) and drop them from memory.
    bool flushRows(std::string& error);
    // After attaching: the index holds exactly the rows the state says (count and digest).
    bool verifyRowIndex(std::string& error) const;
    // State store `verify`: balances and pools trees against their records, holdings and open pools against them.
    bool verifyState(std::string& error) const;
    std::uint64_t rowCount() const { return row_count_; }
    std::uint64_t rowsHeight() const { return rows_height_; }   // the latest block with a row
    std::size_t rowsInMemory() const { return rows_.size(); }
    Hash256 rowsDigest() const;                                  // order-independent, over every row

    // --- dry runs (B3.8): while the journal is active every change is logged, and rollbackJournal()
    // restores the ledger exactly as it was at beginJournal(). Rows are never flushed meanwhile.
    void beginJournal();
    void rollbackJournal();
    bool journalActive() const { return journal_.has_value(); }

    // --- state
    std::uint64_t height() const { return height_; }
    std::size_t historyEntries() const;             // a full scan (measurements)
    // The state store: the view the ledger reads and writes (the Engine also keeps its accounts in it).
    state::StateView& state() { return state_; }
    const state::StateView& state() const { return state_; }
    void useState(state::StateView v) { state_ = std::move(v); }
    // The light part (heights, ring records, rows of the open batch, validator history): written with
    // every commit; the rest is in the store.
    void encode(Writer& w) const;
    bool decode(Reader& r, std::size_t max_text, std::string& error);
    Hash256 digest() const;                         // everything, the store included (a full scan; tests)
    bool operator==(const AssetLedger& o) const;

private:
    struct Entry { std::uint64_t block; i128 net; };
    struct MainPrime { std::uint64_t height; Amount issued; };
    using History = std::vector<Entry>;

    void move(const AssetId& x, const Address& a, i128 delta, std::uint64_t height);
    void touch(std::uint64_t height);
    i128 netAt(const AssetId& x, const Address& a, std::optional<std::uint64_t> t) const;
    Address payeeAt(const RingRecord& r, std::uint64_t height) const;
    const std::vector<Address>* validatorsAt(std::uint64_t height) const;
    void encodeImpl(Writer& w, bool summary) const;  // summary: rows by count and digest only

    std::optional<MainPrime> mainPrime(const Integer& p) const;
    History historyOf(const AssetId& x, const Address& a) const;
    void setHistory(const AssetId& x, const Address& a, const History& h);  // record, holdings and leaf
    std::optional<std::uint64_t> lastPaid(const AssetId& x) const;
    void setPool(const AssetId& x, const Amount& v);                        // record, open set and leaf
    std::vector<Address> holdersOf(const AssetId& x) const;                 // addresses with a record

    std::uint64_t height_{0};                         // the last block applied
    std::uint64_t moved_in_{0};                       // the last block in which a balance moved
    state::StateView state_;                          // primes, balances, payout marks, pools
    std::map<std::uint64_t, RingRecord> rings_;
    std::map<std::pair<std::uint64_t, Integer>, Row> rows_;  // all rows, or those not yet flushed to index_
    std::shared_ptr<RowIndex> index_;                        // B3.5: rows on disk (shared with copies)
    bool rows_external_{false};                              // decoded from a snapshot without its rows
    std::uint64_t row_count_{0};
    Hash256 rows_sum_{};                                     // sum of the row hashes mod 2^256
    std::uint64_t rows_height_{0};
    std::uint64_t index_height_{0};                          // rows in index_ count up to this block (flushed)
    std::vector<std::pair<std::uint64_t, std::vector<Address>>> validators_;

    struct Journal {  // B3.8: what a dry run changed, to undo it
        std::uint64_t height{0}, moved_in{0}, row_count{0}, rows_height{0}, index_height{0};
        Hash256 rows_sum{};
        bool rows_external{false};
        std::vector<std::pair<std::uint64_t, std::vector<Address>>> validators;  // small: copied
        MapUndo<std::map<std::uint64_t, RingRecord>> rings;
        MapUndo<std::map<std::pair<std::uint64_t, Integer>, Row>> rows;
    };
    std::optional<Journal> journal_;  // the store's part is a layer of the view (pushed and popped)
};

}  // namespace primechain::next
