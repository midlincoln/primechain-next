// Drill tool (testnet only, 2026-12-20): one validator's vote to open or close a protocol puzzle (puzzles part 1,
// docs/monetary-layer.md "Puzzles, part 1"), signed with the local consensus key and submitted on the public port.
// Every validator runs it with the same arguments, so all votes name the same proposal (its ID is the puzzle ID).
// Open (discrete log in F_p, p up to the integer limit; the Pratt certificate is built here, g is its witness;
// above 2^64 every p - 1 in the chain must be a product of primes below 2^20 and at most one larger prime):
//   puzzle_vote --key consensus.key --network ID --connect HOST:PORT --p P --prize MICRO --deposit MICRO
//               --window W --explanation FILE --effective H --expiry H --sequence S --digest HEX [--dry-run 1]
// Elliptic curve (check kind 2, docs/puzzles-ec-check.md): add --curve A,B,GX,GY,N (p is the field prime,
// p = 3 mod 4; N the prime order of G, certified here like p).
// Close: the same, with --close PUZZLE_ID instead of --p/--prize/--deposit/--window/--explanation.
#include "client.hpp"
#include "primechain_next/crypto.hpp"
#include "primechain_next/ec.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/pratt.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <iterator>
#include <algorithm>
#include <map>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

Integer powMod(const Integer& b, const Integer& e, const Integer& m) {
    Integer r;
    mpz_powm(r.get_mpz_t(), b.get_mpz_t(), e.get_mpz_t(), m.get_mpz_t());
    return r;
}

std::vector<Integer> g_hints;  // --hints FILE: primes that may divide some n - 1 (from PARI's factor), one per line

// Distinct prime factors of m: the hint primes, trial division below 2^20, then the cofactor must be 1 or a
// probable prime (every factor is proved prime by its own certificate step anyway).
bool factorsOf(Integer m, std::vector<Integer>& out) {
    for (const auto& h : g_hints)
        if (h > 1 && m % h == 0) {
            out.push_back(h);
            while (m % h == 0) m /= h;
        }
    for (unsigned long d = 2; d < (1ul << 20) && d * d <= m; d += (d == 2 ? 1 : 2))
        if (m % d == 0) {
            out.emplace_back(d);
            while (m % d == 0) m /= d;
        }
    if (m > 1) {
        if (mpz_probab_prime_p(m.get_mpz_t(), 40) == 0) return false;
        out.push_back(m);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return true;
}

bool node(const Integer& n, Integer& w, std::vector<Integer>& f) {
    if (!factorsOf(n - 1, f)) return false;
    for (Integer a = 2; a < n; ++a) {
        bool ok = powMod(a, n - 1, n) == 1;
        for (const auto& q : f) ok = ok && powMod(a, (n - 1) / q, n) != 1;
        if (ok) { w = a; return true; }
    }
    return false;
}

bool buildBig(const Integer& p, Integer& w, std::vector<Integer>& f, std::vector<PrattStep>& steps) {
    if (!node(p, w, f)) return false;
    std::map<Integer, PrattStep, std::greater<>> all;
    std::vector<Integer> todo(f.begin(), f.end());
    while (!todo.empty()) {
        const Integer q = todo.back();
        todo.pop_back();
        if (q < kPrattSmall || all.count(q)) continue;
        PrattStep st;
        st.prime = q;
        if (!node(q, st.witness, st.factors)) return false;
        todo.insert(todo.end(), st.factors.begin(), st.factors.end());
        all.emplace(q, st);
    }
    for (auto& [q, st] : all) steps.push_back(st);
    std::string why;
    if (!checkPratt(p, w, f, steps, why)) { std::cerr << "puzzle_vote: certificate fails: " << why << "\n"; return false; }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::map<std::string, std::string> a;
    for (int i = 1; i + 1 < argc; i += 2) a[std::string(argv[i]).substr(2)] = argv[i + 1];
    const bool close = a.count("close") > 0;
    std::vector<const char*> need{"key", "network", "connect", "effective", "expiry", "sequence", "digest"};
    if (!close) for (const char* k : {"p", "prize", "deposit", "window", "explanation"}) need.push_back(k);
    for (const char* k : need)
        if (!a.count(k)) { std::cerr << "puzzle_vote: needs --" << k << "\n"; return 64; }
    std::string error;
    KeyPair key;
    if (!readKeyFile(a["key"], key, error)) { std::cerr << "puzzle_vote: " << error << "\n"; return 1; }
    GovernanceProposal p;
    p.network_id = a["network"];
    if (close) {
        Bytes raw;
        if (!unhex(a["close"], raw) || raw.size() != p.puzzle_id.size()) { std::cerr << "puzzle_vote: bad --close\n"; return 64; }
        p.kind = GovernanceKind::PuzzleClose;
        std::copy(raw.begin(), raw.end(), p.puzzle_id.begin());
    } else {
        p.kind = GovernanceKind::PuzzleOpen;
        Integer prime;
        if (prime.set_str(a["p"], 10) != 0 || prime < 3) { std::cerr << "puzzle_vote: bad --p\n"; return 64; }
        Integer w;
        std::vector<Integer> f;
        std::vector<PrattStep> st;
        if (a.count("hints")) {
            std::ifstream hin(a["hints"]);
            std::string line;
            while (std::getline(hin, line)) {
                Integer h;
                if (!line.empty() && h.set_str(line, 10) == 0) g_hints.push_back(h);
            }
            if (g_hints.empty()) { std::cerr << "puzzle_vote: no primes in --hints\n"; return 64; }
        }
        const bool built = prime.fits_ulong_p() && g_hints.empty() ? pratt::build(prime.get_ui(), w, f, st) : buildBig(prime, w, f, st);
        if (!built) { std::cerr << "puzzle_vote: no certificate for " << prime.get_str() << "\n"; return 1; }
        p.puzzle.check = kPuzzleDiscreteLog;
        if (a.count("curve")) {
            std::vector<Integer> v;
            std::string part;
            std::istringstream in(a["curve"]);
            while (std::getline(in, part, ',')) {
                Integer x;
                if (x.set_str(part, 10) != 0) { std::cerr << "puzzle_vote: bad --curve\n"; return 64; }
                v.push_back(x);
            }
            if (v.size() != 5) { std::cerr << "puzzle_vote: --curve needs A,B,GX,GY,N\n"; return 64; }
            auto& z = p.puzzle;
            z.check = kPuzzleEcLog;
            z.a = v[0]; z.b = v[1]; z.gx = v[2]; z.gy = v[3]; z.n = v[4];
            const bool nb = z.n.fits_ulong_p() && g_hints.empty() ? pratt::build(z.n.get_ui(), z.n_witness, z.n_factors, z.n_steps)
                                               : buildBig(z.n, z.n_witness, z.n_factors, z.n_steps);
            if (!nb) { std::cerr << "puzzle_vote: no certificate for n\n"; return 1; }
        }
        p.puzzle.p = prime;
        p.puzzle.witness = w;
        p.puzzle.factors = f;
        p.puzzle.steps = st;
        p.puzzle.prize = Amount::fromRaw(std::stoull(a["prize"]));
        p.puzzle.deposit = Amount::fromRaw(std::stoull(a["deposit"]));
        p.puzzle.reveal_window = std::stoull(a["window"]);
        std::ifstream in(a["explanation"], std::ios::binary);
        const Bytes text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (text.empty()) { std::cerr << "puzzle_vote: empty or missing --explanation file\n"; return 1; }
        p.puzzle.explanation = sha3(text);
        std::cout << "p = " << prime.get_str() << " (" << mpz_sizeinbase(prime.get_mpz_t(), 2) << " bits, " << st.size() << " steps)" << ", g = " << w.get_str() << ", prime factors of p - 1:";
        for (const auto& q : f) std::cout << " " << q.get_str();
        std::cout << "\n";
    }
    p.effective_height = std::stoull(a["effective"]);
    p.expiry_height = std::stoull(a["expiry"]);
    p.sequence = std::stoull(a["sequence"]);
    Bytes digest;
    if (!unhex(a["digest"], digest) || digest.size() != p.validator_set_digest.size()) { std::cerr << "puzzle_vote: bad --digest\n"; return 64; }
    std::copy(digest.begin(), digest.end(), p.validator_set_digest.begin());
    if (!close && p.puzzle.check == kPuzzleEcLog) {
        std::string why;
        if (!checkEcPuzzleSpec(p.puzzle, why)) { std::cerr << "puzzle_vote: " << why << "\n"; return 1; }
        std::cout << "curve: checks pass (n = " << p.puzzle.n.get_str() << ", " << mpz_sizeinbase(p.puzzle.n.get_mpz_t(), 2) << " bits)\n";
    }
    std::cout << "proposal (puzzle ID) " << hex(proposalId(p)) << "\n";
    if (a.count("dry-run")) return 0;
    GovernanceTx t;
    t.kind = GovernanceTxKind::Vote;
    t.proposal = p;
    t.signer_key = key.public_key;
    auto sig = primechain::crypto::signProtocolMessage(key.secret_key, governanceSigningPayload(t), error);
    if (!sig) { std::cerr << "puzzle_vote: " << error << "\n"; return 1; }
    t.signature = *sig;
    Endpoint e;
    if (!parseEndpoint(a["connect"], e, error)) { std::cerr << "puzzle_vote: " << error << "\n"; return 64; }
    Connection conn(a["network"]);
    if (!conn.open(e, "", 5, error)) { std::cerr << "puzzle_vote: " << error << "\n"; return 2; }
    const auto r = conn.submit(t, 10, error);
    if (!r) { std::cerr << "puzzle_vote: " << error << "\n"; return 2; }
    std::cout << "vote: " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
    return r->code == wire::ResultCode::Accepted ? 0 : 1;
}
