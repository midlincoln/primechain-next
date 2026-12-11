#include "primechain_next/merkle.hpp"

#include "primechain_next/crypto.hpp"

#include <stdexcept>

namespace primechain::next {
namespace {

using primechain::Hash256;

Hash256 tagged(std::uint8_t tag, const Bytes& body) {
    Bytes data;
    data.reserve(body.size() + 1);
    data.push_back(tag);
    data.insert(data.end(), body.begin(), body.end());
    return primechain::crypto::sha3_256(data);
}

Hash256 subtree(const std::vector<Bytes>& leaves, std::size_t begin, std::size_t end) {
    if (end - begin == 1) return tagged(0x00, leaves[begin]);
    std::size_t split = 1;
    while (split * 2 < end - begin) split *= 2;
    const Hash256 left = subtree(leaves, begin, begin + split);
    const Hash256 right = subtree(leaves, begin + split, end);
    Bytes body(left.begin(), left.end());
    body.insert(body.end(), right.begin(), right.end());
    return tagged(0x01, body);
}

Hash256 node(const Hash256& left, const Hash256& right) {
    Bytes body;
    body.reserve(1 + left.size() + right.size());
    body.push_back(0x01);
    body.insert(body.end(), left.begin(), left.end());
    body.insert(body.end(), right.begin(), right.end());
    return primechain::crypto::sha3_256(body);
}

Hash256 subtreeOfHashes(const std::vector<Hash256>& leaves, std::size_t begin, std::size_t end) {
    if (end - begin == 1) return leaves[begin];
    std::size_t split = 1;
    while (split * 2 < end - begin) split *= 2;
    return node(subtreeOfHashes(leaves, begin, begin + split), subtreeOfHashes(leaves, begin + split, end));
}

}  // namespace

Hash256 sha3(const Bytes& data) { return primechain::crypto::sha3_256(data); }

Hash256 merkleLeafHash(const Bytes& leaf) { return tagged(0x00, leaf); }

Hash256 merkleNode(const Hash256& left, const Hash256& right) { return node(left, right); }

Hash256 merkleEmptyRoot() { return tagged(0x02, {}); }

Hash256 merkleRootOfLeafHashes(const std::vector<Hash256>& leaf_hashes) {
    if (leaf_hashes.empty()) return tagged(0x02, {});
    return subtreeOfHashes(leaf_hashes, 0, leaf_hashes.size());
}

Hash256 merkleRoot(const std::vector<Bytes>& leaves) {
    if (leaves.empty()) return tagged(0x02, {});
    return subtree(leaves, 0, leaves.size());
}

void IncrementalMerkle::updateFrom(std::size_t i) {
    for (std::size_t l = 0; levels_[l].size() > 1; ++l) {
        const std::size_t parents = (levels_[l].size() + 1) / 2;
        if (levels_.size() == l + 1) levels_.emplace_back();
        levels_[l + 1].resize(parents);
        const std::size_t p = i / 2;
        const auto& level = levels_[l];
        levels_[l + 1][p] = 2 * p + 1 < level.size() ? node(level[2 * p], level[2 * p + 1]) : level[2 * p];
        i = p;
    }
    // Drop levels above the top (after a truncation the tree may be lower).
    std::size_t top = 0;
    while (levels_[top].size() > 1) ++top;
    levels_.resize(top + 1);
}

void IncrementalMerkle::set(std::size_t i, const Hash256& leaf_hash) {
    if (i > size()) throw std::logic_error("IncrementalMerkle: leaf index past the end");
    if (levels_.empty()) levels_.emplace_back();
    if (i == levels_[0].size()) levels_[0].push_back(leaf_hash);
    else levels_[0][i] = leaf_hash;
    updateFrom(i);
}

void IncrementalMerkle::truncate(std::size_t n) {
    if (n >= size()) return;
    if (n == 0) { levels_.clear(); return; }
    levels_[0].resize(n);
    // The last leaf's path is the only one whose shape may change; shorter levels are resized on the way.
    for (std::size_t l = 0; l + 1 < levels_.size(); ++l) levels_[l + 1].resize((levels_[l].size() + 1) / 2);
    updateFrom(n - 1);
}

Hash256 IncrementalMerkle::root() const {
    if (levels_.empty() || levels_[0].empty()) return tagged(0x02, {});
    return levels_.back()[0];
}

}  // namespace primechain::next
