// The state store (docs/state-store-design.md, section 7): the views over memory and over LMDB against
// a plain model, reopening, copies, the trees against merkle.hpp, and atomic commits under kill -9.
#include "primechain_next/merkle.hpp"
#include "primechain_next/state_store.hpp"

#include <csignal>
#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

using namespace primechain;
using namespace primechain::next;
using namespace primechain::next::state;

namespace {

void require(bool ok, const std::string& what) {
    if (!ok) throw std::runtime_error(what);
}

std::string tempDir(const std::string& name) {
    const auto d = std::filesystem::temp_directory_path() / ("pcn-state-" + name + "-" + std::to_string(::getpid()));
    std::filesystem::remove_all(d);
    return d.string();
}

// The model: a full copy of every table per layer (simple, obviously right, slow).
struct Model {
    using Tables = std::array<std::map<Bytes, Bytes>, kTables>;
    Tables committed;
    std::vector<Tables> layers{Tables{}};  // each layer: the full state as seen at that layer
    Model() { layers[0] = committed; }
    std::map<Bytes, Bytes>& top(Table t) { return layers.back()[static_cast<std::size_t>(t)]; }
    void put(Table t, const Bytes& k, const Bytes& v) { top(t)[k] = v; }
    void erase(Table t, const Bytes& k) { top(t).erase(k); }
    void push() { layers.push_back(layers.back()); }
    void pop() { layers.pop_back(); }
    void commit() {
        if (layers.size() == 1) committed = layers[0];
    }
    std::vector<std::pair<Bytes, Bytes>> scan(Table t, const Bytes& from, const Bytes& prefix) const {
        std::vector<std::pair<Bytes, Bytes>> out;
        const auto& m = layers.back()[static_cast<std::size_t>(t)];
        for (auto it = m.lower_bound(from); it != m.end(); ++it) {
            if (it->first.size() < prefix.size() || !std::equal(prefix.begin(), prefix.end(), it->first.begin())) break;
            out.push_back(*it);
        }
        return out;
    }
};

std::vector<std::pair<Bytes, Bytes>> scanOf(const StateView& v, Table t, const Bytes& from, const Bytes& prefix) {
    std::vector<std::pair<Bytes, Bytes>> out;
    v.scan(t, from, prefix, [&](const Bytes& k, const Bytes& val) {
        out.emplace_back(k, val);
        return true;
    });
    return out;
}

Bytes randomKey(std::mt19937_64& rng) {  // short keys over a small alphabet: many collisions and prefixes
    Bytes k(1 + rng() % 3);
    for (auto& b : k) b = static_cast<std::uint8_t>(rng() % 4);
    return k;
}

void compare(const Model& m, const StateView& v, std::mt19937_64& rng, const std::string& what) {
    for (std::size_t t = 0; t < kTables; ++t) {
        const Table table = static_cast<Table>(t);
        require(scanOf(v, table, {}, {}) == m.scan(table, {}, {}), what + ": full scan of table " + std::to_string(t));
        const Bytes p = randomKey(rng), from = randomKey(rng);
        Bytes start = std::max(p, from);
        require(scanOf(v, table, start, p) == m.scan(table, start, p), what + ": prefix scan");
        const Bytes k = randomKey(rng);
        const auto& mt = m.layers.back()[t];
        const auto it = mt.find(k);
        const auto got = v.get(table, k);
        require(it == mt.end() ? !got : (got && *got == it->second), what + ": get");
    }
    // A scan stopped early returns a prefix of the full one.
    std::vector<std::pair<Bytes, Bytes>> some;
    v.scan(Table::Balances, {}, {}, [&](const Bytes& k, const Bytes& val) {
        some.emplace_back(k, val);
        return some.size() < 3;
    });
    const auto all = m.scan(Table::Balances, {}, {});
    require(some.size() == std::min<std::size_t>(3, all.size()) && std::equal(some.begin(), some.end(), all.begin()),
            what + ": early stop");
}

void randomOps(StateView& v, Model& m, std::mt19937_64& rng, std::size_t steps, const std::string& what) {
    for (std::size_t i = 0; i < steps; ++i) {
        const Table t = static_cast<Table>(rng() % kTables);
        const unsigned op = rng() % 100;
        if (op < 50) {
            const Bytes k = randomKey(rng), val{static_cast<std::uint8_t>(rng()), static_cast<std::uint8_t>(rng())};
            v.put(t, k, val);
            m.put(t, k, val);
        } else if (op < 75) {
            const Bytes k = randomKey(rng);
            v.erase(t, k);
            m.erase(t, k);
        } else if (op < 82 && v.depth() < 4) {
            v.push();
            m.push();
        } else if (op < 89 && v.depth() > 1) {
            v.pop();
            m.pop();
        } else if (op < 95) {
            v.commit();
            if (v.owns()) m.commit();
        }
        compare(m, v, rng, what + " step " + std::to_string(i));
    }
}

void viewTests() {
    std::mt19937_64 rng(7);
    {
        StateView mem;
        Model m;
        randomOps(mem, m, rng, 3000, "memory");
    }
    const std::string dir = tempDir("unit");
    std::string error;
    {
        auto lmdb = openLmdb(dir, 1 << 20, error);  // 1 MB: the map is enlarged on the way (C8)
        require(lmdb != nullptr, "open: " + error);
        StateView v(lmdb);
        Model m;
        randomOps(v, m, rng, 3000, "lmdb");
        while (v.depth() > 1) { v.pop(); m.pop(); }
        v.commit();
        m.commit();
        // Many writes in one commit: the map must grow.
        for (std::uint64_t i = 0; i < 20000; ++i) {
            Bytes k{9};
            appendU64(k, i);
            v.put(Table::Primes, k, Bytes(100, static_cast<std::uint8_t>(i)));
            m.put(Table::Primes, k, Bytes(100, static_cast<std::uint8_t>(i)));
        }
        v.commit();
        m.commit();
        compare(m, v, rng, "after growth");
        // Uncommitted changes are lost on reopen; committed ones are kept.
        const Bytes mine(40, 200), other(40, 201);  // longer than any random key
        require(!v.get(Table::Meta, mine), "the key used below is free");
        v.put(Table::Meta, mine, {4});
        StateView copy = v;  // an independent copy in memory
        require(copy.owns() && copy.get(Table::Meta, mine).has_value(), "the copy has the view's pending changes");
        Model with_pending = m;  // the model plus the view's pending write
        with_pending.put(Table::Meta, mine, {4});
        compare(with_pending, StateView(copy), rng, "copy of an LMDB view");  // committed and pending
        copy.put(Table::Meta, other, {7});
        copy.commit();
        require(copy.get(Table::Meta, other).has_value() && !v.get(Table::Meta, other), "the copy's commit stays in the copy");
        lmdb.reset();
        auto reopened = openLmdb(dir, 1 << 20, error);
        require(reopened != nullptr, "reopen: " + error);
        StateView r(reopened);
        require(!r.get(Table::Meta, mine) && !r.get(Table::Meta, other), "uncommitted changes are not on disk");
        m.layers[0] = m.committed;
        compare(m, r, rng, "reopened");
    }
    {   // A copy of a memory view is independent.
        StateView a;
        a.put(Table::Meta, {1}, {1});
        a.commit();
        StateView b = a;
        b.put(Table::Meta, {1}, {2});
        b.commit();
        require(b.owns() && *a.get(Table::Meta, {1}) == Bytes{1} && *b.get(Table::Meta, {1}) == Bytes{2}, "memory copies are independent");
    }
    std::filesystem::remove_all(dir);
    std::cout << "state store: views over memory and LMDB match the model (6,000 random steps), growth, reopen, copies ok\n";
}

void treeTests() {
    std::mt19937_64 rng(11);
    auto leaf = [](std::uint64_t i) {
        Bytes b;
        appendU64(b, i);
        return merkleLeafHash(b);
    };
    const std::string dir = tempDir("tree");
    std::string error;
    auto lmdb = openLmdb(dir, 1 << 24, error);
    require(lmdb != nullptr, "open: " + error);
    for (int backend = 0; backend < 2; ++backend) {
        StateView v = backend == 0 ? StateView() : StateView(lmdb);
        std::vector<Hash256> ref;
        require(treeRoot(v, TreeId::Accounts) == merkleRootOfLeafHashes({}), "empty tree");
        for (std::uint64_t i = 0; i < 600; ++i) {
            const unsigned op = rng() % 10;
            if (op < 6 || ref.empty()) {
                treeSet(v, TreeId::Accounts, ref.size(), leaf(i));
                ref.push_back(leaf(i));
            } else {
                const std::uint64_t j = rng() % ref.size();
                treeSet(v, TreeId::Accounts, j, leaf(100000 + i));
                ref[j] = leaf(100000 + i);
            }
            if (i % 50 == 0) v.commit();
            require(treeSize(v, TreeId::Accounts) == ref.size(), "tree size");
            require(treeRoot(v, TreeId::Accounts) == merkleRootOfLeafHashes(ref), "tree root after step " + std::to_string(i));
        }
        require(treeRootFromLeaves(v, TreeId::Accounts) == treeRoot(v, TreeId::Accounts), "root from leaves");
        // Dry run: appends and changes in a layer are discarded.
        const Hash256 before = treeRoot(v, TreeId::Accounts);
        v.push();
        treeSet(v, TreeId::Accounts, 3, leaf(999));
        treeSet(v, TreeId::Accounts, ref.size(), leaf(998));
        require(treeRoot(v, TreeId::Accounts) != before, "dry-run change visible inside the layer");
        v.pop();
        require(treeRoot(v, TreeId::Accounts) == before && treeSize(v, TreeId::Accounts) == ref.size(), "dry run discarded");
        // The trees are independent.
        require(treeSize(v, TreeId::Balances) == 0 && treeRoot(v, TreeId::Pools) == merkleRootOfLeafHashes({}), "other trees empty");
        v.commit();
    }
    std::filesystem::remove_all(dir);
    std::cout << "state store: trees in memory and LMDB equal merkleRootOfLeafHashes after 1,200 changes, dry runs ok\n";
}

// C3: a child commits blocks in a loop (each commit: a counter and `count` records that must agree);
// the parent kills it at a random moment, reopens, and checks the store is exactly at some commit.
void crashTests(int rounds) {
    std::mt19937_64 rng(13);
    const std::string dir = tempDir("crash");
    for (int round = 0; round < rounds; ++round) {
        const pid_t child = ::fork();
        require(child >= 0, "fork");
        if (child == 0) {
            std::string error;
            auto b = openLmdb(dir, 1 << 22, error);
            if (!b) _exit(2);
            StateView v(b);
            for (std::uint64_t n = 1;; ++n) {
                const auto prev = v.get(Table::Meta, {'n'});
                const std::uint64_t base = prev ? readU64(*prev, 0) : 0;
                const std::uint64_t next = base + 1;
                for (std::uint64_t k = 0; k < 50; ++k) {  // every record names the commit it belongs to
                    Bytes key{static_cast<std::uint8_t>(k)}, val;
                    appendU64(val, next);
                    v.put(Table::Balances, key, val);
                }
                Bytes c;
                appendU64(c, next);
                v.put(Table::Meta, {'n'}, c);
                v.commit();
            }
        }
        ::usleep(static_cast<useconds_t>(2000 + rng() % 30000));
        ::kill(child, SIGKILL);
        int status = 0;
        ::waitpid(child, &status, 0);
        std::string error;
        auto b = openLmdb(dir, 1 << 22, error);
        require(b != nullptr, "reopen after kill: " + error);
        StateView v(b);
        const auto n = v.get(Table::Meta, {'n'});
        const std::uint64_t at = n ? readU64(*n, 0) : 0;
        std::size_t records = 0;
        v.scanPrefix(Table::Balances, {}, [&](const Bytes&, const Bytes& val) {
            require(readU64(val, 0) == at, "round " + std::to_string(round) + ": a record from another commit");
            ++records;
            return true;
        });
        require(records == (at ? 50u : 0u), "round " + std::to_string(round) + ": records of the commit complete");
    }
    std::filesystem::remove_all(dir);
    std::cout << "state store: " << rounds << " kills during commits, each reopened at exactly one complete commit\n";
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "unit";
        if (mode == "unit") {
            viewTests();
            treeTests();
        } else if (mode == "crash") {
            crashTests(argc > 2 ? std::stoi(argv[2]) : 100);
        } else {
            throw std::runtime_error("usage: primechain-next-state-tests unit|crash [rounds]");
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "state store test failed: " << e.what() << '\n';
        return 1;
    }
}
