#pragma once

// Cash, step 3 part 1 (monetary-layer.md, "Cash step 3, the remaining details"): the hashes the spend
// circuit proves and the depth-32 tree of a kind's notes. Values are field elements of BabyBear given
// as ordinary numbers below p; H is the first 8 lanes of Poseidon2 on 16 lanes (no feed-forward), the
// same as one row of the circuit.
//
//   commitment (the leaf) = H(key[4], randomness[4], denomination, series, network, 2, 0, 0, 0, 0)
//   nullifier             = H(key[4], 1, denomination, series, network, 0, ..., 0)
//   node                  = H(left[8], right[8]); an index bit 0 means the left child
//   empty subtrees: level 0 is eight zeros, level i + 1 = node(empty(i), empty(i))

#include "primechain_next/crypto.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace primechain::next::cash {

using Bytes = primechain::crypto::Bytes;
using Felt = std::uint32_t;
using Digest = std::array<Felt, 8>;
using NoteKey = std::array<Felt, 4>;
constexpr Felt kFieldP = 2013265921u;
constexpr unsigned kTreeDepth = 32;
constexpr std::uint64_t kTreeCapacity = (std::uint64_t{1} << kTreeDepth) - 1;  // one slot left unused
constexpr Felt kTagNullifier = 1, kTagCommitment = 2;

Digest hash16(const std::array<Felt, 16>& input);
Digest nodeHash(const Digest& left, const Digest& right);
Digest noteCommitment(const NoteKey& key, const NoteKey& randomness, Felt denomination, Felt series, Felt network);
Digest noteNullifier(const NoteKey& key, Felt denomination, Felt series, Felt network);

// The network as the circuit's network value: the first 4 bytes of
// SHA3-256("primechain-next/cash-network" || network id), little endian, below 2^30.
Felt networkNumber(const std::string& network_id);

const Digest& emptySubtree(unsigned level);  // level 0 .. kTreeDepth

// A kind's tree as validators keep it: the count and the frontier (the left node waiting at each level).
struct Tree {
    std::uint64_t size{0};
    std::array<Digest, kTreeDepth> frontier{};
    Digest root() const;
    bool append(const Digest& leaf);  // false when full
    bool operator==(const Tree&) const = default;
};

// For wallets and tests: the 32 siblings of leaf `index`, bottom up, from all the leaves.
std::array<Digest, kTreeDepth> pathOf(const std::vector<Digest>& leaves, std::uint64_t index);
Digest rootFromPath(const Digest& leaf, std::uint64_t index, const std::array<Digest, kTreeDepth>& path);

// 32 bytes: eight little-endian u32. Decoding refuses a value not below p.
void appendDigest(Bytes& out, const Digest& d);
bool readDigest(const std::uint8_t* in, Digest& out);
bool validDigest(const Digest& d);

}  // namespace primechain::next::cash
