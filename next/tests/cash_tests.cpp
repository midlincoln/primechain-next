// Tests of the cash hashes and tree (cash.hpp; step 3 part 1).
#include "primechain_next/cash.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/stark_spend.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <random>
#include <set>
#include <string>

using namespace primechain::next::cash;

namespace {
int failures = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %-62s %s\n", what.c_str(), ok ? "ok" : "FAILED");
    if (!ok) ++failures;
}
Digest randomDigest(std::mt19937_64& g) {
    Digest d;
    for (auto& v : d) v = static_cast<Felt>(g() % kFieldP);
    return d;
}
// The root the slow way: hash the whole tree level by level, empty subtrees past the end.
Digest naiveRoot(std::vector<Digest> level) {
    for (unsigned i = 0; i < kTreeDepth; ++i) {
        std::vector<Digest> up((level.size() + 1) / 2);
        for (std::size_t k = 0; k < up.size(); ++k)
            up[k] = nodeHash(level[2 * k], 2 * k + 1 < level.size() ? level[2 * k + 1] : emptySubtree(i));
        level.swap(up);
    }
    return level.empty() ? emptySubtree(kTreeDepth) : level[0];
}
// The fixed notes of the engine's cash test (next_tests.cpp, cashTests): three value notes of 1,000 in
// series 1, two stamps of 10 in series 2, on the default network. Writes the witnesses of a refresh
// (value note 0, stamp 0, to a new note) and a redemption (value note 1, stamp 1, to a fixed payee).
int writeChainWitnesses(const std::string& dir, const std::string& network_id, const std::string& payee) {
    const Felt net = networkNumber(network_id);
    std::vector<Digest> values, stamps;
    auto vkey = [](unsigned i) { return NoteKey{i + 1, 21, 22, 23}; };
    auto vrnd = [](unsigned i) { return NoteKey{i + 101, 31, 32, 33}; };
    auto skey = [](unsigned j) { return NoteKey{j + 51, 41, 42, 43}; };
    auto srnd = [](unsigned j) { return NoteKey{j + 151, 61, 62, 63}; };
    for (unsigned i = 0; i < 3; ++i) values.push_back(noteCommitment(vkey(i), vrnd(i), 1000, 1, net));
    for (unsigned j = 0; j < 2; ++j) stamps.push_back(noteCommitment(skey(j), srnd(j), 10, 2, net));
    auto note = [&](std::ofstream& o, Felt den, Felt series, const NoteKey& k, const NoteKey& r, const std::vector<Digest>& leaves,
                    unsigned index) {
        o << den << ' ' << series;
        for (auto v : k) o << ' ' << v;
        for (auto v : r) o << ' ' << v;
        o << ' ' << index;
        for (const auto& s : pathOf(leaves, index))
            for (auto v : s) o << ' ' << v;
        o << '\n';
    };
    std::ofstream a(dir + "/chain_refresh.witness");
    a << "0 " << net << '\n';
    note(a, 1000, 1, vkey(0), vrnd(0), values, 0);
    note(a, 10, 2, skey(0), srnd(0), stamps, 0);
    for (auto v : noteCommitment({7, 7, 7, 7}, {8, 8, 8, 8}, 1000, 1, net)) a << v << ' ';
    a << '\n';
    std::ofstream b(dir + "/chain_redeem.witness");
    b << "1 " << net << '\n';
    note(b, 1000, 1, vkey(1), vrnd(1), values, 1);
    note(b, 10, 2, skey(1), srnd(1), stamps, 1);
    for (auto v : primechain::next::cashPayeeValues(payee)) b << v << ' ';
    b << '\n';
    std::printf("network %u; witnesses written to %s\n", net, dir.c_str());
    return a && b ? 0 : 1;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 5 && std::strcmp(argv[1], "chain-witness") == 0) return writeChainWitnesses(argv[2], argv[3], argv[4]);
    // Plonky3's own known answer (baby-bear/src/poseidon2.rs, test_default_babybear_poseidon2_width_16).
    std::array<Felt, 16> s = {894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831,
                              120589055, 19776022, 42382981, 1831865506, 724844064, 171220207, 1299207443,
                              227047920, 1783754913};
    const std::array<Felt, 16> expected = {516096821, 90309867, 1101817252, 1660784290, 360715097, 1789519026,
                                           1788910906, 563338433, 319524748, 1741414159, 1650859320, 894311162,
                                           1121347488, 1692793758, 1052633829, 1344246938};
    primechain_next::stark::poseidon2Permute(s);
    check(s == expected, "Poseidon2 width 16 matches Plonky3's known answer");

    Tree t;
    check(t.root() == emptySubtree(kTreeDepth), "the empty tree's root is the empty subtree of depth 32");

    std::mt19937_64 g(7);
    std::vector<Digest> leaves;
    bool roots_ok = true, paths_ok = true;
    for (unsigned n = 1; n <= 70; ++n) {
        leaves.push_back(randomDigest(g));
        t.append(leaves.back());
        const Digest r = t.root();
        if (r != naiveRoot(leaves)) roots_ok = false;
        for (std::uint64_t i = 0; i < leaves.size(); ++i)
            if (rootFromPath(leaves[i], i, pathOf(leaves, i)) != r) paths_ok = false;
    }
    check(roots_ok && t.size == 70, "frontier root equals the full tree's, 1 to 70 leaves");
    check(paths_ok, "every leaf's path leads to the root");
    auto wrong = pathOf(leaves, 5);
    check(rootFromPath(leaves[5], 4, wrong) != t.root(), "a path used at the wrong index fails");
    Tree full;
    full.size = kTreeCapacity;
    check(!full.append(leaves[0]), "a full tree refuses another leaf");

    const NoteKey key = {1, 2, 3, 4}, rnd = {5, 6, 7, 8};
    const Felt net = networkNumber("primechain-next-testnet-5");
    check(net < (1u << 30), "network number below 2^30");
    check(net != networkNumber("primechain-next-testnet-6"), "another network, another number");
    std::set<Digest> seen = {noteNullifier(key, 1000, 1, net), noteNullifier(key, 10000, 1, net),
                             noteNullifier(key, 1000, 2, net), noteNullifier(key, 1000, 1, net + 1),
                             noteCommitment(key, rnd, 1000, 1, net), noteCommitment(key, rnd, 10000, 1, net)};
    check(seen.size() == 6, "nullifiers and commitments differ by kind and network");

    Bytes b;
    appendDigest(b, leaves[0]);
    Digest back;
    check(b.size() == 32 && readDigest(b.data(), back) && back == leaves[0], "a digest round-trips in 32 bytes");
    b[0] = 0x01; b[1] = 0x00; b[2] = 0x00; b[3] = 0x78;  // 0x78000001 = p
    check(!readDigest(b.data(), back), "a digest value of p is refused");

    std::printf(failures ? "%d FAILED\n" : "all passed\n", failures);
    return failures ? 1 : 0;
}
