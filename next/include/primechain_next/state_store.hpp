#pragma once
// The state store (docs/state-store-design.md): the validator's view of the chain at its latest block,
// kept in tables of byte keys and values. Two backends hold the committed state: one in memory (tests,
// in-memory engines, the reference) and one in LMDB (validators). A StateView puts layers of pending
// changes on top: layer 0 is the open block, committed when the block is sealed; further layers are
// pushed for dry runs and popped (discarded) afterwards. The store never defines anything: the engine
// computes leaves and roots from values, so every backend gives the same state root.
#include "primechain_next/model.hpp"

#include <array>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace primechain::next::state {

enum class Table : std::uint8_t {
    Meta = 0,      // fixed names: format, genesis, height, tree sizes, the light state
    Primes = 1,    // prime -> height, nominal issue
    Tree = 2,      // tree id + level + index -> node hash
    Balances = 3,  // asset id + address -> leaf index, R13 entries
    Pools = 4,     // asset id -> leaf index, amount
    LastPaid = 5,  // asset id -> latest row block that paid its holders
    Accounts = 6,  // address -> leaf index, public key, nonce
    PoolsOpen = 7, // asset id -> (empty): the pools with a nonzero amount (paid out each epoch)
    Holdings = 8,  // address (length-prefixed) + asset id -> (empty): the assets an address has entries for
    CashLeaves = 9,      // cash step 3: kind (series, denomination; 4 + 4 bytes) + index -> note commitment (32 bytes)
    CashNullifiers = 10, // nullifier (32 bytes) -> kind + height
    CashLots = 11,       // kind + sequence -> one lot of a vault (asset, amount), oldest first
    CashClaims = 12,     // cash claims: seals, claims by note, by nullifier and in the order they are paid (engine_cash.cpp)
};
constexpr std::size_t kTables = 13;

// Calls f(key, value) for each key >= from that starts with prefix, in increasing byte order, until f
// returns false.
using ScanFn = std::function<bool(const Bytes& key, const Bytes& value)>;

class Backend {
public:
    using Changes = std::map<std::pair<Table, Bytes>, std::optional<Bytes>>;  // nullopt: erase
    virtual ~Backend() = default;
    virtual std::optional<Bytes> get(Table t, const Bytes& key) const = 0;
    virtual void scan(Table t, const Bytes& from, const Bytes& prefix, const ScanFn& f) const = 0;
    // Applies all changes atomically and durably (LMDB: one synced write transaction). Throws on failure.
    virtual void commit(const Changes& changes) = 0;
    // A deep copy, or nullptr when the backend cannot be copied (LMDB).
    virtual std::unique_ptr<Backend> clone() const = 0;
    // The number of committed records in a table (LMDB: from the B-tree's statistics, O(1)).
    virtual std::uint64_t count(Table t) const = 0;
};

std::shared_ptr<Backend> memoryBackend();
// The LMDB environment in directory `dir` (created if missing). map_size: the address space reserved
// for the file (it grows as used, and the map is enlarged when full).
std::shared_ptr<Backend> openLmdb(const std::string& dir, std::uint64_t map_size, std::string& error);

class StateView {
public:
    StateView();                                     // a new, empty memory backend
    explicit StateView(std::shared_ptr<Backend> backend);
    // A copy is independent of the original: a memory backend is copied, and a view over LMDB is copied
    // into a new memory backend (a full read, O(state): only tests and the test-only copy mode of dry
    // runs copy an engine; validators' dry runs push a layer instead). LMDB must not be opened twice in
    // one process, so a copy never shares the file.
    StateView(const StateView& o);
    StateView& operator=(const StateView& o);
    StateView(StateView&&) noexcept = default;
    StateView& operator=(StateView&&) noexcept = default;

    std::optional<Bytes> get(Table t, const Bytes& key) const;
    void scan(Table t, const Bytes& from, const Bytes& prefix, const ScanFn& f) const;
    void scanPrefix(Table t, const Bytes& prefix, const ScanFn& f) const { scan(t, prefix, prefix, f); }
    void put(Table t, const Bytes& key, Bytes value);
    void erase(Table t, const Bytes& key);

    // A read-only view of the committed state alone (no pending layers), sharing the backend: the
    // background scrub (design section 10) checks what is on disk, not the open block.
    StateView committed() const;
    // Committed records in a table; only for a view without pending changes (throws otherwise).
    std::uint64_t count(Table t) const;

    void push();  // a dry-run layer
    void pop();   // discards the top layer (never layer 0)
    std::size_t depth() const { return layers_.size(); }
    // At depth 1 and owning the backend: writes layer 0 to the backend and empties it. Otherwise
    // (a dry run, or a read-only copy): nothing; the changes stay in the layers.
    void commit();
    bool owns() const { return owns_; }
    std::size_t pending() const;  // changes in all layers (for tests and measurements)

private:
    using Layer = std::map<std::pair<Table, Bytes>, std::optional<Bytes>>;
    std::shared_ptr<Backend> backend_;
    std::vector<Layer> layers_;
    bool owns_{true};
};

// ---------------------------------------------------------------- key encodings (byte order = logical order)

Bytes integerKey(const Integer& n);  // 1-byte length + big-endian magnitude: numeric order (n < 2^2040)
void appendU64(Bytes& out, std::uint64_t v);  // big-endian
std::uint64_t readU64(const Bytes& in, std::size_t at);

// ---------------------------------------------------------------- append-only Merkle trees in the store

enum class TreeId : std::uint8_t { Balances = 1, Pools = 2, Accounts = 3, Primes = 4 };

// The RFC 6962 tree of merkle.hpp (a last node without a sibling is carried up), kept by levels in
// Table::Tree, with its leaf count in Table::Meta. The root equals merkleRootOfLeafHashes(leaves).
std::uint64_t treeSize(const StateView& v, TreeId id);
// Sets leaf i (a leaf hash); i == treeSize appends. Recomputes the path (about log2(n) hashes).
void treeSet(StateView& v, TreeId id, std::uint64_t i, const Hash256& leaf_hash);
Hash256 treeRoot(const StateView& v, TreeId id);
std::optional<Hash256> treeLeaf(const StateView& v, TreeId id, std::uint64_t i);
// Recomputes the root from the stored leaves alone (verify; O(n)).
Hash256 treeRootFromLeaves(const StateView& v, TreeId id);
// `verify` (design section 5), streaming: add() each record's recomputed leaf at its index (it must match
// the stored leaf, once per index); finish() checks every index was seen and every stored node above the
// leaves against its children. Memory: one bit per leaf.
// The scrub's pieces (design section 10), each bounded so it fits in a short slice:
// one record's recomputed leaf against the stored leaf at its index;
bool checkLeaf(const StateView& v, TreeId id, std::uint64_t index, const Hash256& leaf_hash, std::string& error);
// stored nodes above the leaves against their children, from (level, parent index) on, at most `limit`
// nodes; `done` when the top is passed. The position is updated so the next call continues.
struct NodeCursor {
    std::uint8_t level{0};  // the children's level
    std::uint64_t parent{0};
};
bool checkTreeNodes(const StateView& v, TreeId id, NodeCursor& at, std::uint64_t limit, bool& done, std::string& error);

class TreeCheck {
public:
    TreeCheck(const StateView& v, TreeId id);
    bool add(std::uint64_t index, const Hash256& leaf_hash, std::string& error);
    bool finish(std::string& error) const;
private:
    const StateView& v_;
    TreeId id_;
    std::uint64_t size_;
    std::uint64_t count_{0};
    std::vector<bool> seen_;
};

}  // namespace primechain::next::state
