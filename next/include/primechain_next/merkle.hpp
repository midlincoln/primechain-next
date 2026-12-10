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

}  // namespace primechain::next
