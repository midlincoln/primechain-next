#include "primechain_next/state_store.hpp"

#include "primechain_next/merkle.hpp"

#include <lmdb.h>

#include <filesystem>
#include <stdexcept>

namespace primechain::next::state {
namespace {

bool startsWith(const Bytes& key, const Bytes& prefix) {
    return key.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), key.begin());
}

// ---------------------------------------------------------------- memory backend

class MemoryBackend final : public Backend {
public:
    std::optional<Bytes> get(Table t, const Bytes& key) const override {
        const auto& m = tables_[static_cast<std::size_t>(t)];
        const auto it = m.find(key);
        if (it == m.end()) return std::nullopt;
        return it->second;
    }
    void scan(Table t, const Bytes& from, const Bytes& prefix, const ScanFn& f) const override {
        const auto& m = tables_[static_cast<std::size_t>(t)];
        for (auto it = m.lower_bound(from); it != m.end() && startsWith(it->first, prefix); ++it)
            if (!f(it->first, it->second)) return;
    }
    void commit(const Changes& changes) override {
        for (const auto& [k, v] : changes) {
            auto& m = tables_[static_cast<std::size_t>(k.first)];
            if (v) m.insert_or_assign(k.second, *v);
            else m.erase(k.second);
        }
    }
    std::unique_ptr<Backend> clone() const override { return std::make_unique<MemoryBackend>(*this); }

private:
    std::array<std::map<Bytes, Bytes>, kTables> tables_;
};

// ---------------------------------------------------------------- LMDB backend

std::string lmdbError(const char* what, int rc) { return std::string(what) + ": " + mdb_strerror(rc); }

class LmdbBackend final : public Backend {
public:
    ~LmdbBackend() override {
        if (read_) mdb_txn_abort(read_);
        if (env_) mdb_env_close(env_);
    }

    bool open(const std::string& dir, std::uint64_t map_size, std::string& error) {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) { error = "state store: cannot create " + dir + ": " + ec.message(); return false; }
        int rc = mdb_env_create(&env_);
        if (rc) { error = lmdbError("state store: env", rc); return false; }
        map_size_ = map_size;
        if ((rc = mdb_env_set_maxdbs(env_, kTables)) || (rc = mdb_env_set_mapsize(env_, map_size_)) ||
            (rc = mdb_env_open(env_, dir.c_str(), MDB_NOTLS, 0600))) {
            error = lmdbError("state store: open", rc);
            return false;
        }
        MDB_txn* txn = nullptr;
        if ((rc = mdb_txn_begin(env_, nullptr, 0, &txn))) { error = lmdbError("state store: begin", rc); return false; }
        for (std::size_t i = 0; i < kTables; ++i) {
            const std::string name = "t" + std::to_string(i);
            if ((rc = mdb_dbi_open(txn, name.c_str(), MDB_CREATE, &dbi_[i]))) {
                mdb_txn_abort(txn);
                error = lmdbError("state store: table", rc);
                return false;
            }
        }
        if ((rc = mdb_txn_commit(txn))) { error = lmdbError("state store: create tables", rc); return false; }
        return true;
    }

    std::optional<Bytes> get(Table t, const Bytes& key) const override {
        MDB_val k{key.size(), const_cast<std::uint8_t*>(key.data())}, v{};
        const int rc = mdb_get(reader(), dbi_[static_cast<std::size_t>(t)], &k, &v);
        if (rc == MDB_NOTFOUND) return std::nullopt;
        if (rc) throw std::runtime_error(lmdbError("state store: get", rc));
        const auto* p = static_cast<const std::uint8_t*>(v.mv_data);
        return Bytes(p, p + v.mv_size);
    }

    void scan(Table t, const Bytes& from, const Bytes& prefix, const ScanFn& f) const override {
        MDB_cursor* c = nullptr;
        int rc = mdb_cursor_open(reader(), dbi_[static_cast<std::size_t>(t)], &c);
        if (rc) throw std::runtime_error(lmdbError("state store: cursor", rc));
        struct Closer { MDB_cursor* c; ~Closer() { mdb_cursor_close(c); } } closer{c};
        MDB_val k{from.size(), const_cast<std::uint8_t*>(from.data())}, v{};
        rc = from.empty() ? mdb_cursor_get(c, &k, &v, MDB_FIRST) : mdb_cursor_get(c, &k, &v, MDB_SET_RANGE);
        while (rc == 0) {
            const auto* kp = static_cast<const std::uint8_t*>(k.mv_data);
            const auto* vp = static_cast<const std::uint8_t*>(v.mv_data);
            Bytes key(kp, kp + k.mv_size);
            if (!startsWith(key, prefix)) return;
            if (!f(key, Bytes(vp, vp + v.mv_size))) return;
            rc = mdb_cursor_get(c, &k, &v, MDB_NEXT);
        }
        if (rc != MDB_NOTFOUND) throw std::runtime_error(lmdbError("state store: scan", rc));
    }

    void commit(const Changes& changes) override {
        endRead();  // the reader sees the new state after the commit
        for (;;) {
            MDB_txn* txn = nullptr;
            int rc = mdb_txn_begin(env_, nullptr, 0, &txn);
            if (rc) throw std::runtime_error(lmdbError("state store: begin", rc));
            for (const auto& [key, value] : changes) {
                const MDB_dbi dbi = dbi_[static_cast<std::size_t>(key.first)];
                MDB_val k{key.second.size(), const_cast<std::uint8_t*>(key.second.data())};
                if (value) {
                    MDB_val v{value->size(), const_cast<std::uint8_t*>(value->data())};
                    rc = mdb_put(txn, dbi, &k, &v, 0);
                } else {
                    rc = mdb_del(txn, dbi, &k, nullptr);
                    if (rc == MDB_NOTFOUND) rc = 0;
                }
                if (rc) break;
            }
            if (rc == 0) rc = mdb_txn_commit(txn);  // synced (no MDB_NOSYNC)
            else mdb_txn_abort(txn);
            if (rc == 0) return;
            if (rc != MDB_MAP_FULL) throw std::runtime_error(lmdbError("state store: commit", rc));
            // C8: enlarge the map and retry; a full disk fails the next write and stops the validator.
            map_size_ *= 2;
            if ((rc = mdb_env_set_mapsize(env_, map_size_))) throw std::runtime_error(lmdbError("state store: grow", rc));
        }
    }

    std::unique_ptr<Backend> clone() const override { return nullptr; }

private:
    MDB_txn* reader() const {
        if (!read_) {
            const int rc = mdb_txn_begin(env_, nullptr, MDB_RDONLY, &read_);
            if (rc) throw std::runtime_error(lmdbError("state store: read", rc));
        }
        return read_;
    }
    void endRead() {
        if (read_) mdb_txn_abort(read_);
        read_ = nullptr;
    }

    MDB_env* env_{nullptr};
    std::array<MDB_dbi, kTables> dbi_{};
    mutable MDB_txn* read_{nullptr};
    std::uint64_t map_size_{0};
};

}  // namespace

std::shared_ptr<Backend> memoryBackend() { return std::make_shared<MemoryBackend>(); }

std::shared_ptr<Backend> openLmdb(const std::string& dir, std::uint64_t map_size, std::string& error) {
    auto b = std::make_shared<LmdbBackend>();
    if (!b->open(dir, map_size, error)) return nullptr;
    return b;
}

// ---------------------------------------------------------------- view

StateView::StateView() : StateView(memoryBackend()) {}

StateView::StateView(std::shared_ptr<Backend> backend) : backend_(std::move(backend)), layers_(1) {}

StateView::StateView(const StateView& o) : layers_(o.layers_), owns_(o.owns_) {
    if (auto c = o.backend_->clone()) {
        backend_ = std::shared_ptr<Backend>(std::move(c));
        return;
    }
    Backend::Changes all;  // the committed state, read in full into memory
    for (std::size_t t = 0; t < kTables; ++t)
        o.backend_->scan(static_cast<Table>(t), {}, {}, [&](const Bytes& k, const Bytes& v) {
            all.emplace(std::make_pair(static_cast<Table>(t), k), v);
            return true;
        });
    backend_ = memoryBackend();
    backend_->commit(all);
}

StateView& StateView::operator=(const StateView& o) {
    if (this != &o) {
        StateView copy(o);
        *this = std::move(copy);
    }
    return *this;
}

std::optional<Bytes> StateView::get(Table t, const Bytes& key) const {
    const auto k = std::make_pair(t, key);
    for (auto l = layers_.rbegin(); l != layers_.rend(); ++l)
        if (const auto it = l->find(k); it != l->end()) return it->second;
    return backend_->get(t, key);
}

void StateView::scan(Table t, const Bytes& from, const Bytes& prefix, const ScanFn& f) const {
    // The pending changes in range, the upper layers winning; then merged with the backend's keys.
    std::map<Bytes, const std::optional<Bytes>*> pending;
    for (const auto& layer : layers_)
        for (auto it = layer.lower_bound({t, from}); it != layer.end() && it->first.first == t &&
                                                     startsWith(it->first.second, prefix); ++it)
            pending.insert_or_assign(it->first.second, &it->second);
    auto next = pending.begin();
    bool go = true;
    auto emitPendingBelow = [&](const Bytes* key) {  // pending keys < key (all of them if key is null)
        for (; go && next != pending.end() && (!key || next->first < *key); ++next)
            if (*next->second) go = f(next->first, **next->second);
    };
    backend_->scan(t, from, prefix, [&](const Bytes& key, const Bytes& value) {
        emitPendingBelow(&key);
        if (!go) return false;
        if (next != pending.end() && next->first == key) {  // changed or erased in a layer
            if (*next->second) go = f(key, **next->second);
            ++next;
            return go;
        }
        go = f(key, value);
        return go;
    });
    emitPendingBelow(nullptr);
}

void StateView::put(Table t, const Bytes& key, Bytes value) { layers_.back().insert_or_assign({t, key}, std::move(value)); }

void StateView::erase(Table t, const Bytes& key) { layers_.back().insert_or_assign({t, key}, std::nullopt); }

void StateView::push() { layers_.emplace_back(); }

void StateView::pop() {
    if (layers_.size() <= 1) throw std::logic_error("state view: no dry-run layer to discard");
    layers_.pop_back();
}

void StateView::commit() {
    if (layers_.size() != 1 || !owns_) return;
    backend_->commit(layers_[0]);
    layers_[0].clear();
}

std::size_t StateView::pending() const {
    std::size_t n = 0;
    for (const auto& l : layers_) n += l.size();
    return n;
}

// ---------------------------------------------------------------- keys

Bytes integerKey(const Integer& n) {
    if (n < 0) throw std::invalid_argument("integer key: negative");
    const Bytes mag = integerMagnitude(n);
    if (mag.size() > 255) throw std::invalid_argument("integer key: too large");
    Bytes out;
    out.reserve(1 + mag.size());
    out.push_back(static_cast<std::uint8_t>(mag.size()));
    out.insert(out.end(), mag.begin(), mag.end());
    return out;
}

void appendU64(Bytes& out, std::uint64_t v) {
    for (int s = 56; s >= 0; s -= 8) out.push_back(static_cast<std::uint8_t>(v >> s));
}

std::uint64_t readU64(const Bytes& in, std::size_t at) {
    if (at + 8 > in.size()) throw std::out_of_range("readU64");
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | in[at + i];
    return v;
}

// ---------------------------------------------------------------- trees

namespace {

Bytes nodeKey(TreeId id, std::uint8_t level, std::uint64_t index) {
    Bytes k{static_cast<std::uint8_t>(id), level};
    appendU64(k, index);
    return k;
}

Bytes sizeKey(TreeId id) { return Bytes{'t', 'r', 'e', 'e', static_cast<std::uint8_t>(id)}; }

Hash256 toHash(const Bytes& b) {
    if (b.size() != 32) throw std::runtime_error("state store: bad node");
    Hash256 h;
    std::copy(b.begin(), b.end(), h.begin());
    return h;
}

Hash256 node(const StateView& v, TreeId id, std::uint8_t level, std::uint64_t index) {
    const auto b = v.get(Table::Tree, nodeKey(id, level, index));
    if (!b) throw std::runtime_error("state store: missing tree node");
    return toHash(*b);
}

}  // namespace

std::uint64_t treeSize(const StateView& v, TreeId id) {
    const auto b = v.get(Table::Meta, sizeKey(id));
    return b ? readU64(*b, 0) : 0;
}

void treeSet(StateView& v, TreeId id, std::uint64_t i, const Hash256& leaf_hash) {
    std::uint64_t size = treeSize(v, id);
    if (i > size) throw std::logic_error("state tree: leaf index past the end");
    if (i == size) {
        ++size;
        Bytes s;
        appendU64(s, size);
        v.put(Table::Meta, sizeKey(id), s);
    }
    v.put(Table::Tree, nodeKey(id, 0, i), Bytes(leaf_hash.begin(), leaf_hash.end()));
    // Up the path: level l has ceil(size_l-1 / 2) nodes; a last node without a sibling is carried up.
    std::uint64_t width = size;
    for (std::uint8_t level = 0; width > 1; ++level) {
        const std::uint64_t p = i / 2;
        const Hash256 left = node(v, id, level, 2 * p);
        const Hash256 up = 2 * p + 1 < width ? merkleNode(left, node(v, id, level, 2 * p + 1)) : left;
        v.put(Table::Tree, nodeKey(id, static_cast<std::uint8_t>(level + 1), p), Bytes(up.begin(), up.end()));
        i = p;
        width = (width + 1) / 2;
    }
}

Hash256 treeRoot(const StateView& v, TreeId id) {
    std::uint64_t width = treeSize(v, id);
    if (width == 0) return merkleEmptyRoot();
    std::uint8_t level = 0;
    while (width > 1) {
        width = (width + 1) / 2;
        ++level;
    }
    return node(v, id, level, 0);
}

std::optional<Hash256> treeLeaf(const StateView& v, TreeId id, std::uint64_t i) {
    if (i >= treeSize(v, id)) return std::nullopt;
    return node(v, id, 0, i);
}

Hash256 treeRootFromLeaves(const StateView& v, TreeId id) {
    const std::uint64_t n = treeSize(v, id);
    std::vector<Hash256> leaves;
    leaves.reserve(n);
    for (std::uint64_t i = 0; i < n; ++i) leaves.push_back(node(v, id, 0, i));
    return merkleRootOfLeafHashes(leaves);
}

TreeCheck::TreeCheck(const StateView& v, TreeId id) : v_(v), id_(id), size_(treeSize(v, id)), seen_(size_, false) {}

bool TreeCheck::add(std::uint64_t index, const Hash256& leaf_hash, std::string& error) {
    const std::string name = "tree " + std::to_string(static_cast<int>(id_));
    if (index >= size_ || seen_[index]) {
        error = name + ": record index " + std::to_string(index) + (index >= size_ ? " past the end" : " used twice");
        return false;
    }
    seen_[index] = true;
    ++count_;
    if (node(v_, id_, 0, index) != leaf_hash) {
        error = name + ": leaf " + std::to_string(index) + " does not match its record";
        return false;
    }
    return true;
}

bool TreeCheck::finish(std::string& error) const {
    const std::string name = "tree " + std::to_string(static_cast<int>(id_));
    if (count_ != size_) {
        error = name + ": " + std::to_string(count_) + " records for " + std::to_string(size_) + " leaves";
        return false;
    }
    // Every stored node above the leaves, level by level, from the stored level below (streaming).
    std::uint64_t width = size_;
    for (std::uint8_t level = 0; width > 1; ++level) {
        for (std::uint64_t p = 0; 2 * p < width; ++p) {
            const Hash256 left = node(v_, id_, level, 2 * p);
            const Hash256 up = 2 * p + 1 < width ? merkleNode(left, node(v_, id_, level, 2 * p + 1)) : left;
            if (node(v_, id_, static_cast<std::uint8_t>(level + 1), p) != up) {
                error = name + ": node (level " + std::to_string(level + 1) + ", " + std::to_string(p) + ") does not match its children";
                return false;
            }
        }
        width = (width + 1) / 2;
    }
    return true;
}

}  // namespace primechain::next::state
