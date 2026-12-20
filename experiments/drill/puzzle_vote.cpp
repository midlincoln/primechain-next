// Drill tool (testnet only, 2026-12-20): one validator's vote to open or close a protocol puzzle (puzzles part 1,
// docs/monetary-layer.md "Puzzles, part 1"), signed with the local consensus key and submitted on the public port.
// Every validator runs it with the same arguments, so all votes name the same proposal (its ID is the puzzle ID).
// Open (discrete log in F_p, p < 2^64; the Pratt certificate is built here, g is its witness):
//   puzzle_vote --key consensus.key --network ID --connect HOST:PORT --p P --prize MICRO --deposit MICRO
//               --window W --explanation FILE --effective H --expiry H --sequence S --digest HEX [--dry-run 1]
// Close: the same, with --close PUZZLE_ID instead of --p/--prize/--deposit/--window/--explanation.
#include "client.hpp"
#include "primechain_next/crypto.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/pratt.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>

using namespace primechain::next;
using namespace primechain::next::client;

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
        const std::uint64_t prime = std::stoull(a["p"]);
        Integer w;
        std::vector<Integer> f;
        std::vector<PrattStep> st;
        if (!pratt::build(prime, w, f, st)) { std::cerr << "puzzle_vote: " << prime << " is not prime\n"; return 1; }
        p.puzzle.check = kPuzzleDiscreteLog;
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
        std::cout << "p = " << prime << ", g = " << w.get_str() << ", prime factors of p - 1:";
        for (const auto& q : f) std::cout << " " << q.get_str();
        std::cout << "\n";
    }
    p.effective_height = std::stoull(a["effective"]);
    p.expiry_height = std::stoull(a["expiry"]);
    p.sequence = std::stoull(a["sequence"]);
    Bytes digest;
    if (!unhex(a["digest"], digest) || digest.size() != p.validator_set_digest.size()) { std::cerr << "puzzle_vote: bad --digest\n"; return 64; }
    std::copy(digest.begin(), digest.end(), p.validator_set_digest.begin());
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
