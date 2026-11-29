#pragma once
// B3.8: undo logs for dry runs (b3.7-measurements.md section 6, problem 1). A dry run applies a
// value to the engine itself with the journals active and rolls it back afterwards, instead of
// copying the whole engine: the cost follows what the value touches, not the history.
//
// Each journal remembers, for every key written while it is active, the value the key had before
// its first write (or that it was absent); rollback() restores exactly those keys. Ordered maps
// and sets have no other state, so the restored container equals the original one.
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>

namespace primechain::next {

template <class Map>
class MapUndo {
public:
    using Key = typename Map::key_type;
    using Value = typename Map::mapped_type;

    bool active() const { return active_; }
    void begin() {
        if (active_) throw std::logic_error("journal already active");
        active_ = true;
        saved_.clear();
    }
    // Call before writing m[key] (insert, assign, modify through a reference, or erase).
    void note(const Map& m, const Key& key) {
        if (!active_ || saved_.count(key)) return;
        const auto it = m.find(key);
        saved_.emplace(key, it == m.end() ? std::nullopt : std::optional<Value>(it->second));
    }
    void rollback(Map& m) {
        for (auto& [key, old] : saved_) {
            if (old) m.insert_or_assign(key, std::move(*old));
            else m.erase(key);
        }
        saved_.clear();
        active_ = false;
    }
    template <class F>
    void forEachKey(F&& f) const {
        for (const auto& [key, old] : saved_) f(key);
    }

private:
    bool active_{false};
    std::map<Key, std::optional<Value>> saved_;
};

template <class Set>
class SetUndo {
public:
    using Key = typename Set::key_type;

    bool active() const { return active_; }
    void begin() {
        if (active_) throw std::logic_error("journal already active");
        active_ = true;
        saved_.clear();
    }
    void note(const Set& s, const Key& key) {
        if (active_ && !saved_.count(key)) saved_.emplace(key, s.count(key) != 0);
    }
    void rollback(Set& s) {
        for (const auto& [key, present] : saved_) {
            if (present) s.insert(key);
            else s.erase(key);
        }
        saved_.clear();
        active_ = false;
    }

private:
    bool active_{false};
    std::map<Key, bool> saved_;
};

}  // namespace primechain::next
