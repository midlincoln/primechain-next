#pragma once
// Binary Merkle tree over SHA3-256 (RFC 6962 shape: split at the largest power of two below n,
// no leaf duplication). Leaf = H(0x00 || data), node = H(0x01 || left || right), empty = H(0x02).
#include "primechain_next/numbers.hpp"
#include "primechain_next/crypto.hpp"

#include <vector>

namespace primechain::next {

primechain::Hash256 sha3(const Bytes& data);
primechain::Hash256 merkleRoot(const std::vector<Bytes>& leaves);
// B3.8: the same tree from leaf hashes already computed (leaf hash = H(0x00 || data)), so callers
// can cache the leaf hashes of records that did not change.
primechain::Hash256 merkleLeafHash(const Bytes& leaf);
primechain::Hash256 merkleRootOfLeafHashes(const std::vector<primechain::Hash256>& leaf_hashes);


// The tree's inner node H(0x01 || left || right) and the root of an empty tree H(0x02).
primechain::Hash256 merkleNode(const primechain::Hash256& left, const primechain::Hash256& right);
primechain::Hash256 merkleEmptyRoot();

// D21 (testnet 2): the same tree kept by levels, so setting or appending one leaf recomputes only its
// path (about log2(n) hashes). The root always equals merkleRootOfLeafHashes(leaves): a last node
// without a sibling is carried up unchanged, which is the RFC 6962 shape.
class IncrementalMerkle {
public:
    std::size_t size() const { return levels_.empty() ? 0 : levels_[0].size(); }
    // Sets leaf i (a leaf hash, H(0x00 || data)); i == size() appends.
    void set(std::size_t i, const primechain::Hash256& leaf_hash);
    void truncate(std::size_t n);  // keeps the first n leaves
    primechain::Hash256 root() const;
    void clear() { levels_.clear(); }

private:
    void updateFrom(std::size_t i);
    std::vector<std::vector<primechain::Hash256>> levels_;
};

}  // namespace primechain::next
