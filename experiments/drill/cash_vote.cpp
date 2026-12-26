// Drill tool (testnet only, 2026-12-25): one validator's vote to open a cash series, signed with the local
// consensus key and submitted on the public port. A stand-in until T2 brings the governance CLI.
// Usage: cash_vote --key consensus.key --network ID --connect HOST:PORT --series N --role value|stamp
//                  --denominations D[,D...] (micro-units, increasing) --expiry H --sequence S --digest HEX
//        cash_vote ... --action freeze|unfreeze|close --series N --denomination D --report TEXT
//                  [--claim-blocks N --late-blocks N] --expiry H --sequence S --digest HEX
#include "client.hpp"
#include "primechain_next/crypto.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/model.hpp"
#include <iostream>
#include <map>
#include <sstream>

using namespace primechain::next;
using namespace primechain::next::client;

int main(int argc, char** argv) {
    std::map<std::string, std::string> a;
    for (int i = 1; i + 1 < argc; i += 2) a[std::string(argv[i]).substr(2)] = argv[i + 1];
    const std::string action = a.count("action") ? a["action"] : "open";
    if (action != "open" && action != "freeze" && action != "unfreeze" && action != "close") { std::cerr << "cash_vote: unknown --action\n"; return 64; }
    std::vector<std::string> needs{"key", "network", "connect", "series", "expiry", "sequence", "digest"};
    if (action == "open") needs.insert(needs.end(), {"role", "denominations"});
    else needs.insert(needs.end(), {"denomination", "report"});
    if (action == "close") needs.insert(needs.end(), {"claim-blocks", "late-blocks"});
    for (const auto& k : needs)
        if (!a.count(k)) { std::cerr << "cash_vote: needs --" << k << "\n"; return 64; }
    if (action == "open" && a["role"] != "value" && a["role"] != "stamp") { std::cerr << "cash_vote: --role is value or stamp\n"; return 64; }
    std::string error;
    KeyPair key;
    if (!readKeyFile(a["key"], key, error)) { std::cerr << "cash_vote: " << error << "\n"; return 1; }
    GovernanceProposal p;
    p.network_id = a["network"];
    if (action != "open") {
        p.kind = action == "close" ? GovernanceKind::CashClose : GovernanceKind::CashFreeze;
        p.cash_kind_series = static_cast<std::uint32_t>(std::stoul(a["series"]));
        p.cash_kind_denomination = static_cast<std::uint32_t>(std::stoul(a["denomination"]));
        p.cash_freeze = action == "freeze";
        p.evidence = sha3(Bytes(a["report"].begin(), a["report"].end()));
        if (action == "close") {
            p.cash_claim_blocks = std::stoull(a["claim-blocks"]);
            p.cash_late_blocks = std::stoull(a["late-blocks"]);
        }
    } else {
        p.kind = GovernanceKind::CashSeriesOpen;
        p.cash_series.series = static_cast<std::uint32_t>(std::stoul(a["series"]));
        p.cash_series.role = a["role"] == "value" ? CashRole::Value : CashRole::Stamp;
        std::stringstream in(a["denominations"]);
        for (std::string d; std::getline(in, d, ',');) p.cash_series.denominations.push_back(static_cast<std::uint32_t>(std::stoul(d)));
    }
    p.expiry_height = std::stoull(a["expiry"]);
    p.sequence = std::stoull(a["sequence"]);
    Bytes digest;
    if (!unhex(a["digest"], digest) || digest.size() != p.validator_set_digest.size()) { std::cerr << "cash_vote: bad --digest\n"; return 64; }
    std::copy(digest.begin(), digest.end(), p.validator_set_digest.begin());
    GovernanceTx t;
    t.kind = GovernanceTxKind::Vote;
    t.proposal = p;
    t.signer_key = key.public_key;
    auto sig = primechain::crypto::signProtocolMessage(key.secret_key, governanceSigningPayload(t), error);
    if (!sig) { std::cerr << "cash_vote: " << error << "\n"; return 1; }
    t.signature = *sig;
    Endpoint e;
    if (!parseEndpoint(a["connect"], e, error)) { std::cerr << "cash_vote: " << error << "\n"; return 64; }
    Connection conn(a["network"]);
    if (!conn.open(e, "", 5, error)) { std::cerr << "cash_vote: " << error << "\n"; return 2; }
    const auto r = conn.submit(t, 10, error);
    if (!r) { std::cerr << "cash_vote: " << error << "\n"; return 2; }
    std::cout << "vote on proposal " << hex(proposalId(p)) << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
    return r->code == wire::ResultCode::Accepted ? 0 : 1;
}
