// Tests of our own spend proof verifier (docs/stark-verifier-spec.md, "Tests the C++ verifier
// must pass"). The vectors come from the Rust prover (experiments/stark_cash/vectors).
#include "primechain_next/stark_plonky3.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

using namespace primechain_next::stark;

namespace {
int failures = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %-58s %s\n", what.c_str(), ok ? "ok" : "FAILED");
    if (!ok) ++failures;
}
std::string hex(const std::array<std::uint8_t, 32>& h) {
    std::string s;
    char b[3];
    for (auto x : h) { std::snprintf(b, sizeof b, "%02x", x); s += b; }
    return s;
}
std::vector<std::uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(f), {});
}
std::array<std::uint32_t, kSpendPublicValues> readPublic(const std::string& path) {
    std::ifstream f(path);
    std::array<std::uint32_t, kSpendPublicValues> v{};
    for (auto& x : v) f >> x;
    return v;
}

void primitives() {
    using namespace detail;
    check(hex(keccak256({})) == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "Keccak-256 of the empty string");
    check(hex(sha3_256ForTest({'a', 'b', 'c'})) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "SHA3-256 of \"abc\" (same permutation)");
    std::vector<std::uint8_t> long_msg(200, 0x61);
    check(hex(sha3_256ForTest(long_msg)).size() == 64, "a message longer than one block");
    bool orders = true;
    for (unsigned k = 1; k < 28; ++k)
        orders &= detail::pow(twoAdicGenerator(k), std::uint64_t{1} << (k - 1)) == kP - 1;
    check(orders, "omega_k has order exactly 2^k, k = 1..27");
    check(detail::pow(31u, (kP - 1) / 2) == kP - 1 && detail::pow(31u, (kP - 1) / 3) != 1 && detail::pow(31u, (kP - 1) / 5) != 1, "31 generates the multiplicative group");
}

void vectors(const std::string& dir) {
    const auto honest = readFile(dir + "/honest.proof");
    const auto pub = readPublic(dir + "/honest.public");
    check(!honest.empty(), "honest proof read (" + std::to_string(honest.size()) + " bytes)");
    const auto t0 = std::chrono::steady_clock::now();
    const VerifyResult r = verifySpend(honest, pub);
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    check(r.accepted, "honest proof accepted" + (r.accepted ? " in " + std::to_string(static_cast<int>(ms)) + " ms" : ": " + r.reason));

    const auto redeem = readFile(dir + "/redeem.proof");
    const auto rpub = readPublic(dir + "/redeem.public");
    const VerifyResult rr = verifySpend(redeem, rpub);
    check(rr.accepted && rpub[kPubMode] == 1, "honest redemption accepted" + (rr.accepted ? std::string() : ": " + rr.reason));
    auto payee = rpub;
    payee[kPubOut + 3] ^= 1;
    check(!verifySpend(redeem, payee).accepted, "redemption to another payee refused");
    auto as_refresh = rpub;
    as_refresh[kPubMode] = 0;
    check(!verifySpend(redeem, as_refresh).accepted, "redemption presented as a refresh refused");
    auto bad_mode = pub;
    bad_mode[kPubMode] = 2;
    check(!verifySpend(honest, bad_mode).accepted, "mode 2 refused");

    const VerifyResult forged = verifySpend(readFile(dir + "/forged.proof"), readPublic(dir + "/forged.public"));
    check(!forged.accepted && forged.reason == "the spend rules do not hold at zeta",
          "forged proof (note not in the tree) refused: " + forged.reason);

    for (unsigned k : {0u, 8u, 16u, 24u, 32u, 40u, 41u, 42u, 43u, 44u, 45u}) {
        auto p = pub;
        p[k] = (p[k] + 1) % detail::kP;
        const VerifyResult x = verifySpend(honest, p);
        check(!x.accepted, "public value " + std::to_string(k) + " changed: refused (" + x.reason + ")");
    }
    auto big = pub;
    big[0] = detail::kP;
    check(!verifySpend(honest, big).accepted, "public value p (out of range) refused");
}

void tampering(const std::string& dir, unsigned flips) {
    const auto honest = readFile(dir + "/honest.proof");
    const auto pub = readPublic(dir + "/honest.public");
    std::mt19937_64 rng(2026);
    unsigned refused = 0;
    for (unsigned n = 0; n < flips; ++n) {
        auto b = honest;
        b[rng() % b.size()] ^= static_cast<std::uint8_t>(1u << (rng() % 8));
        refused += !verifySpend(b, pub).accepted;
    }
    check(refused == flips, "flipped bit at " + std::to_string(flips) + " random places: " + std::to_string(refused) + " refused");
    unsigned cut_refused = 0, cuts = 0;
    for (std::size_t len = 0; len < honest.size(); len += 997, ++cuts) {
        std::vector<std::uint8_t> b(honest.begin(), honest.begin() + len);
        cut_refused += !verifySpend(b, pub).accepted;
    }
    check(cut_refused == cuts, "truncated at " + std::to_string(cuts) + " lengths: all refused");
    auto extra = honest;
    extra.push_back(0);
    check(!verifySpend(extra, pub).accepted, "one extra byte refused");
    check(!verifySpend({}, pub).accepted, "empty file refused");
    std::vector<std::uint8_t> huge_count(honest.begin(), honest.begin() + 40);
    for (int i = 0; i < 9; ++i) huge_count.push_back(0xff);
    huge_count.push_back(0x01);
    check(!verifySpend(huge_count, pub).accepted, "an absurd count refused without allocating");
}

// Our verifier and Plonky3's must give the same answer on everything here.
void both(const std::string& dir, unsigned flips) {
    // Outside reviewer 1 (2026-12-26): this used to pass with nothing compared. CMake leaves the test out of a
    // build without Plonky3; run by hand there, it fails.
    check(havePlonky3(), "this build has Plonky3's verifier to compare with (it was built with PRIMECHAIN_WITHOUT_PLONKY3)");
    struct Sample { std::string name; bool good; };
    for (const Sample& s : {Sample{"honest", true}, {"redeem", true}, {"chain_refresh", true}, {"chain_redeem", true}, {"forged", false}}) {
        const auto proof = readFile(dir + "/" + s.name + ".proof");
        const auto pub = readPublic(dir + "/" + s.name + ".public");
        const auto t0 = std::chrono::steady_clock::now();
        const bool ours = verifySpend(proof, pub).accepted;
        const auto t1 = std::chrono::steady_clock::now();
        const bool theirs = verifySpendPlonky3(proof, pub).accepted;
        const auto t2 = std::chrono::steady_clock::now();
        auto ms = [](auto a, auto b) { return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count()); };
        check(!proof.empty() && ours == s.good && theirs == s.good,
              s.name + (s.good ? ": both accept (" : ": both refuse (") + ms(t0, t1) + " and " + ms(t1, t2) + " ms)");
    }
    const auto honest = readFile(dir + "/honest.proof");
    const auto pub = readPublic(dir + "/honest.public");
    // Every public value, four changes each, on a refresh and on a redemption. The two modes bind
    // different parts of the statement (out is the new note's commitment in one and the payee in the
    // other), so the sweep on the refresh alone leaves the redemption's half untested.
    for (const std::string& sample : {std::string("honest"), std::string("redeem")}) {
        const auto proof = readFile(dir + "/" + sample + ".proof");
        const auto base = readPublic(dir + "/" + sample + ".public");
        unsigned accepted = 0;
        for (std::size_t k = 0; k < kSpendPublicValues; ++k)
            for (std::uint32_t v : {(base[k] + 1) % detail::kP, detail::kP, base[k] + detail::kP, 0xffffffffu}) {
                auto p = base;
                p[k] = v;
                accepted += verifySpend(proof, p).accepted + verifySpendPlonky3(proof, p).accepted;
            }
        check(accepted == 0, sample + ": every public value, 4 changes each: both refuse");
    }
    std::mt19937_64 rng(4);
    unsigned ours = 0, theirs = 0;
    for (unsigned n = 0; n < flips; ++n) {
        auto b = honest;
        const std::size_t at = n < flips / 4 ? n * 4 : rng() % b.size();  // the start (lengths, options) densely
        b[at] ^= static_cast<std::uint8_t>(1u << (rng() % 8));
        ours += !verifySpend(b, pub).accepted;
        theirs += !verifySpendPlonky3(b, pub).accepted;
    }
    check(ours == flips && theirs == flips, std::to_string(flips) + " flipped bits: refused by ours " + std::to_string(ours) +
                                                ", by Plonky3's " + std::to_string(theirs));
    unsigned cut = 0, cuts = 0;
    for (std::size_t len = 0; len < honest.size(); len += 4999, ++cuts) {
        const std::vector<std::uint8_t> b(honest.begin(), honest.begin() + static_cast<std::ptrdiff_t>(len));
        cut += !verifySpend(b, pub).accepted && !verifySpendPlonky3(b, pub).accepted;
    }
    check(cut == cuts, "truncated proofs: both refuse");
    auto extra = honest;
    extra.push_back(0);
    check(!verifySpend(extra, pub).accepted && !verifySpendPlonky3(extra, pub).accepted, "one byte more: both refuse");
    std::vector<std::uint8_t> junk(150000);
    for (auto& x : junk) x = static_cast<std::uint8_t>(rng());
    check(!verifySpend(junk, pub).accepted && !verifySpendPlonky3(junk, pub).accepted, "random bytes: both refuse");
    bool disagreed = true, failed = true;
    check(verifySpendBoth(honest, pub, disagreed, failed).accepted && !disagreed && !failed, "the check a validator makes accepts the honest proof");
}
// Spec test 3, the last part: a flipped bit at every byte of the honest proof (bit i mod 8 at byte i), each
// refused by ours and by Plonky3's. About 150,000 runs, hours on one core: run off the validators, never in
// ctest. `jobs` processes take every jobs-th byte; `from` resumes at a byte. A refusal is the only right
// answer: one acceptance by either is a fault, named with its byte, and the run goes on.
int everyByte(const std::string& dir, unsigned jobs, std::size_t from) {
    if (!havePlonky3()) { std::fprintf(stderr, "every-byte: this build has no Plonky3 verifier\n"); return 2; }
    const auto honest = readFile(dir + "/honest.proof");
    const auto pub = readPublic(dir + "/honest.public");
    if (!verifySpend(honest, pub).accepted || !verifySpendPlonky3(honest, pub).accepted) {
        std::fprintf(stderr, "every-byte: the honest proof is not accepted: wrong files?\n");
        return 2;
    }
    const std::size_t n = honest.size();
    std::printf("every-byte: %zu bytes from byte %zu, %u process(es); both verifiers on each\n", n - from, from, jobs);
    std::fflush(stdout);
    std::vector<pid_t> kids;
    for (unsigned j = 0; j < jobs; ++j) {
        const pid_t pid = ::fork();
        if (pid < 0) { std::perror("fork"); return 2; }
        if (pid > 0) { kids.push_back(pid); continue; }
        const auto t0 = std::chrono::steady_clock::now();
        std::size_t done = 0, bad = 0;
        for (std::size_t i = from + j; i < n; i += jobs) {
            auto p = honest;
            p[i] ^= static_cast<std::uint8_t>(1u << (i % 8));
            const bool ours = verifySpend(p, pub).accepted, theirs = verifySpendPlonky3(p, pub).accepted;
            if (ours || theirs) {
                ++bad;
                std::printf("FAULT at byte %zu (bit %zu): accepted by %s\n", i, i % 8, ours && theirs ? "both" : ours ? "ours" : "Plonky3's");
                std::fflush(stdout);
            }
            ++done;
            if (j == 0 && done % 1000 == 0) {
                const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                const double left = s / static_cast<double>(done) * static_cast<double>((n - i) / jobs);
                std::printf("  at byte %zu of %zu, %.0f min so far, about %.0f min left (to resume: from %zu)\n", i, n, s / 60, left / 60,
                            i > jobs * 1000 ? i - jobs * 1000 : 0);
                std::fflush(stdout);
            }
        }
        std::printf("  process %u: %zu bytes, %zu accepted\n", j, done, bad);
        std::fflush(stdout);
        ::_exit(bad == 0 ? 0 : 1);
    }
    int failed = 0;
    for (const pid_t pid : kids) {
        int status = 0;
        ::waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) ++failed;
    }
    std::printf(failed == 0 ? "every-byte: PASS, every flipped byte from %zu refused by both verifiers\n"
                            : "every-byte: FAILED, see the FAULT lines above (from byte %zu)\n", from);
    return failed == 0 ? 0 : 1;
}
}  // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "unit";
    const std::string dir = argc > 2 ? argv[2] : "experiments/stark_cash/vectors";
    if (mode == "unit") primitives();
    else if (mode == "vectors") vectors(dir);
    else if (mode == "tamper") tampering(dir, argc > 3 ? static_cast<unsigned>(std::stoul(argv[3])) : 200);
    else if (mode == "both") both(dir, argc > 3 ? static_cast<unsigned>(std::stoul(argv[3])) : 400);
    else if (mode == "every-byte") return everyByte(dir, argc > 3 ? static_cast<unsigned>(std::stoul(argv[3])) : 1,
                                                    argc > 4 ? static_cast<std::size_t>(std::stoull(argv[4])) : 0);
    else { std::fprintf(stderr, "usage: %s unit|vectors|tamper|both [vector dir] [flips] | every-byte DIR [processes] [from byte]\n", argv[0]); return 2; }
    std::printf("%s\n", failures ? "FAILED" : "all passed");
    return failures ? 1 : 0;
}
