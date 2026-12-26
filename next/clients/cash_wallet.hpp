#pragma once
// Cash in the wallet (docs/monetary-layer.md, cash step 5; the founder's 8 points, 2026-12-25): notes made
// from the wallet's key, the request and note texts, the wallet's record of its notes, and the prover
// program, which runs with the network system calls blocked.
#include "client.hpp"
#include "primechain_next/cash.hpp"
#include "primechain_next/model.hpp"

#include <array>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace primechain::next::cashwallet {

using cash::Digest;
using cash::Felt;
using Kind = std::pair<std::uint32_t, std::uint32_t>;  // series, denomination

// ---------------------------------------------------------------- notes
struct Secret {
    cash::NoteKey key{}, randomness{};
    bool operator==(const Secret&) const = default;
};
// Point 1: note `index` of a kind comes from the wallet's secret key and the network, so the key file (or its
// 24 words) finds the notes again. Whoever has the key has the notes.
Hash256 noteSeed(const Bytes& secret_key, const std::string& network_id);
Secret noteSecret(const Hash256& seed, const Kind& kind, std::uint64_t index);
Digest commitmentOf(const Secret& s, const Kind& kind, Felt network);
Digest nullifierOf(const Secret& s, const Kind& kind, Felt network);
std::string digestHex(const Digest& d);

// ---------------------------------------------------------------- texts (points 2 to 4)
// "pccashreq1-HEX": the commitments of 1 to 8 new notes of one kind; nothing secret in it.
struct Request {
    Felt network{0};
    Kind kind;
    std::vector<Digest> leaves;
    bool operator==(const Request&) const = default;
};
std::string encodeRequest(const Request& r);
bool decodeRequest(const std::string& text, Request& out, std::string& error);
// "pccashnote1-HEX": the note itself. Whoever reads it can spend it.
struct NoteText {
    Felt network{0};
    Kind kind;
    Secret secret;
    bool operator==(const NoteText&) const = default;
};
std::string encodeNote(const NoteText& n);
bool decodeNote(const std::string& text, NoteText& out, std::string& error);

// "pccashseal1-HEX": sealed claims on notes of closed kinds; nothing secret in it. Anyone may send them.
struct SealText {
    Felt network{0};
    std::vector<Hash256> seals;
    bool operator==(const SealText&) const = default;
};
std::string encodeSeals(const SealText& s);
bool decodeSeals(const std::string& text, SealText& out, std::string& error);
// The salt of the claim on a note: from the note's secret and the payee, so that a repeated command makes the same seal.
Hash256 claimSalt(const Hash256& wallet_seed, const Secret& note, const Address& payee);

// ---------------------------------------------------------------- the wallet's record
// Beside the key file, mode 0600, one line per event; no secrets in it. Locked while a command runs, so two
// commands never pick the same note. The chain and the key can rebuild it (`cash --recover`).
class Record {
public:
    ~Record();
    bool open(const std::string& path, std::string& error);
    bool existed() const { return existed_; }
    bool append(const std::string& line, std::string& error);  // on disk before it returns

    enum class State { Sending, Spent, Given };
    struct Use {
        State state{State::Sending};
        std::string target;  // Sending: the out values (hex), so that a repeated command uses the same note
    };
    std::map<Kind, std::uint64_t> next;                            // the next unused index
    std::map<std::pair<Kind, std::uint64_t>, Use> uses;            // notes not free to use
    std::map<std::string, std::uint64_t> taken;                    // a taken note's nullifier -> our new note's index

private:
    void apply(const std::string& line);
    int fd_{-1};
    bool existed_{false};
};

// ---------------------------------------------------------------- the prover (point 7)
struct SpendNote {
    Kind kind;
    Secret secret;
    std::uint64_t leaf{0};                        // its place in the kind's tree
    std::array<Digest, cash::kTreeDepth> path{};
};
std::string witnessText(bool redeem, Felt network, const SpendNote& value, const SpendNote& stamp, const Digest& out);
// Runs `program` with nothing but the witness; false with `error` if it fails. The proof is checked with our
// verifier and its public values against what was asked before it is returned.
bool prove(const std::string& program, bool redeem, Felt network, const SpendNote& value, const SpendNote& stamp, const Digest& out,
           std::array<std::uint32_t, kCashPublicValues>& public_values, Bytes& proof, std::string& error);
std::string defaultProver();  // primechain-cash-prover beside this program
// In a child process before exec: no sockets, no other process's memory. False where it cannot be done.
bool blockNetwork();

}  // namespace primechain::next::cashwallet
