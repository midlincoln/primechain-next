// Cash, step 3 part 1: the circuit's hashes and a kind's tree (see cash.hpp).
#include "primechain_next/cash.hpp"

#include "primechain_next/stark_spend.hpp"

#include <stdexcept>

namespace primechain::next::cash {

Digest hash16(const std::array<Felt, 16>& input) {
    std::array<Felt, 16> s = input;
    primechain_next::stark::poseidon2Permute(s);
    Digest d;
    for (unsigned i = 0; i < 8; ++i) d[i] = s[i];
    return d;
}

Digest nodeHash(const Digest& left, const Digest& right) {
    std::array<Felt, 16> s;
    for (unsigned i = 0; i < 8; ++i) {
        s[i] = left[i];
        s[8 + i] = right[i];
    }
    return hash16(s);
}

Digest noteCommitment(const NoteKey& key, const NoteKey& randomness, Felt denomination, Felt series, Felt network) {
    std::array<Felt, 16> s{};
    for (unsigned i = 0; i < 4; ++i) {
        s[i] = key[i];
        s[4 + i] = randomness[i];
    }
    s[8] = denomination;
    s[9] = series;
    s[10] = network;
    s[11] = kTagCommitment;
    return hash16(s);
}

Digest noteNullifier(const NoteKey& key, Felt denomination, Felt series, Felt network) {
    std::array<Felt, 16> s{};
    for (unsigned i = 0; i < 4; ++i) s[i] = key[i];
    s[4] = kTagNullifier;
    s[5] = denomination;
    s[6] = series;
    s[7] = network;
    return hash16(s);
}

Felt networkNumber(const std::string& network_id) {
    const std::string label = "primechain-next/cash-network";
    Bytes msg(label.begin(), label.end());
    msg.insert(msg.end(), network_id.begin(), network_id.end());
    const auto h = primechain::crypto::sha3_256(msg);
    const Felt v = Felt{h[0]} | Felt{h[1]} << 8 | Felt{h[2]} << 16 | Felt{h[3]} << 24;
    return v & 0x3fffffffu;
}

const Digest& emptySubtree(unsigned level) {
    static const std::array<Digest, kTreeDepth + 1> table = [] {
        std::array<Digest, kTreeDepth + 1> t{};
        for (unsigned i = 0; i < kTreeDepth; ++i) t[i + 1] = nodeHash(t[i], t[i]);
        return t;
    }();
    if (level > kTreeDepth) throw std::out_of_range("cash tree level");
    return table[level];
}

Digest Tree::root() const {
    Digest cur = emptySubtree(0);
    for (unsigned i = 0; i < kTreeDepth; ++i)
        cur = (size >> i & 1) ? nodeHash(frontier[i], cur) : nodeHash(cur, emptySubtree(i));
    return cur;
}

bool Tree::append(const Digest& leaf) {
    if (size >= kTreeCapacity) return false;
    Digest node = leaf;
    for (unsigned i = 0; i < kTreeDepth; ++i) {
        if (!(size >> i & 1)) {
            frontier[i] = node;
            break;
        }
        node = nodeHash(frontier[i], node);
    }
    ++size;
    return true;
}

std::array<Digest, kTreeDepth> pathOf(const std::vector<Digest>& leaves, std::uint64_t index) {
    if (index >= leaves.size()) throw std::out_of_range("cash leaf index");
    std::array<Digest, kTreeDepth> path;
    std::vector<Digest> level = leaves;
    for (unsigned i = 0; i < kTreeDepth; ++i) {
        const std::uint64_t sib = index ^ 1;
        path[i] = sib < level.size() ? level[sib] : emptySubtree(i);
        std::vector<Digest> up((level.size() + 1) / 2);
        for (std::size_t k = 0; k < up.size(); ++k)
            up[k] = nodeHash(level[2 * k], 2 * k + 1 < level.size() ? level[2 * k + 1] : emptySubtree(i));
        level.swap(up);
        index >>= 1;
    }
    return path;
}

Digest rootFromPath(const Digest& leaf, std::uint64_t index, const std::array<Digest, kTreeDepth>& path) {
    Digest cur = leaf;
    for (unsigned i = 0; i < kTreeDepth; ++i) cur = (index >> i & 1) ? nodeHash(path[i], cur) : nodeHash(cur, path[i]);
    return cur;
}

void appendDigest(Bytes& out, const Digest& d) {
    for (Felt v : d)
        for (unsigned b = 0; b < 4; ++b) out.push_back(static_cast<std::uint8_t>(v >> (8 * b)));
}

bool readDigest(const std::uint8_t* in, Digest& out) {
    for (unsigned i = 0; i < 8; ++i) {
        out[i] = Felt{in[4 * i]} | Felt{in[4 * i + 1]} << 8 | Felt{in[4 * i + 2]} << 16 | Felt{in[4 * i + 3]} << 24;
        if (out[i] >= kFieldP) return false;
    }
    return true;
}

bool validDigest(const Digest& d) {
    for (Felt v : d)
        if (v >= kFieldP) return false;
    return true;
}

}  // namespace primechain::next::cash
