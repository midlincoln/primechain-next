#pragma once
// Consensus messages and their canonical encodings (A3.1), in the shared library (A3.2 rule 3):
// validators, miners and wallets read the same proposals, votes, decisions and certificates, and a
// wallet or light client checks a certificate with the same code as a validator. Nothing here
// depends on the engine; the consensus state machine (Node) is in consensus.hpp.
#include "primechain_next/model.hpp"
#include "primechain_next/rings.hpp"

#include <functional>
#include <optional>
#include <vector>

namespace primechain::next {

// The contents of a closing-prime decision, in order (A3-1). Hash of the sealed header included,
// so a certificate binds the block (F7).
struct PrimeContents {
    std::vector<Transfer> transfers;
    std::vector<GovernanceTx> governance;
    std::vector<RingCommit> ring_commits;  // B3.4
    std::vector<RingPayee> ring_payees;    // reveals ride in ring batches (B3.6)
    std::vector<NoteTx> notes;             // M2
    std::vector<BankTx> banks;             // M3
    std::vector<RefusalMark> refused;          // bank drill fix 1: included as refused
    std::vector<PuzzleTx> puzzles;             // puzzles part 1
    std::vector<CashTx> cash;                  // cash step 3
    std::vector<Bytes> cash_proofs;            // the cash sidecar: the proof of each spend in `cash`, in order (not in the block)
    Hash256 header_hash{};
};

// A ring batch as a consensus value (B3.6): the batch and the signed works its groups name
// (journal data, D15).
struct RingBatchValue {
    RingBatch batch;
    std::vector<RingWork> works;
};

namespace consensus {

// Instance (h, k): decision number k within open block h (A3-1).
struct InstanceId {
    std::uint64_t h{0};
    std::uint64_t k{0};
    auto operator<=>(const InstanceId&) const = default;
};

enum class Phase : std::uint8_t { Prevote = 1, Precommit = 2 };

inline std::size_t quorum(std::size_t n) { return n == 0 ? 0 : (2 * n + 2) / 3; }  // ceil(2n/3)

// A3-3: precommit signatures of a quorum, in validator order, with a signer bitmap. It is not part
// of any block's identity (D9).
struct Certificate {
    InstanceId id;
    std::uint64_t round{0};
    Hash256 value{};
    std::vector<std::uint8_t> signers;  // bitmap over the validator set active at the instance
    std::vector<Bytes> signatures;      // one per set bit, in validator order
};

// A proposed value. `previous` is the certificate of the previous instance; embedding it makes
// the proposer-skip counters part of agreed data, so every validator computes the same proposer
// (like Tendermint's LastCommit). Absent only for the very first instance of a chain.
// B3.6 (A3-1, R1): a ring batch is the third kind, in the same sequence. It is valid only if the
// previous decision was not a ring batch (at most one between two main decisions); it is always
// optional, so a prime closes without one.
struct Value {
    enum class Kind : std::uint8_t { Range = 1, Prime = 2, RingBatch = 3 } kind{Kind::Range};
    RangeSubmission range;            // Kind::Range
    PrimeSubmission prime;            // Kind::Prime
    PrimeContents contents;           // Kind::Prime: transfers and governance, in order
    RingBatchValue ring;              // Kind::RingBatch: the batch and the signed works it names
    // B3.8: the value hash covers a ring batch and the hashes of its attached works (in order), not
    // the works themselves. Once a ring batch is applied, the decision log keeps it without its works
    // (ring.works empty, their hashes here), so the logged value still hashes to what the certificate
    // signed; a node that catches up or restarts applies it as a certified batch.
    bool ring_works_dropped{false};
    std::vector<Hash256> ring_work_hashes;  // only when ring_works_dropped
    std::optional<Certificate> previous;
};
std::vector<Hash256> attachedWorkHashes(const Value& value);  // B3.8: of ring.works, or the kept hashes
Value withoutWorks(const Value& value);                       // B3.8: the form kept in the decision log

struct Proposal {
    InstanceId id;
    std::uint64_t round{0};
    std::int64_t valid_round{-1};
    Value value;
    std::uint32_t proposer{0};  // validator index
    Bytes signature;
};

struct Vote {
    InstanceId id;
    std::uint64_t round{0};
    Phase phase{Phase::Prevote};
    std::optional<Hash256> value;  // nullopt = nil
    std::uint32_t signer{0};       // validator index
    Bytes signature;
};

struct Decision {  // a decided value with its certificate; also the unit of catch-up
    InstanceId id;
    Value value;
    Certificate certificate;
};

struct SyncRequest {  // "send me your decisions from instance `from` onward"
    InstanceId from;
};

// Signature scheme used for consensus messages. Production: ML-DSA (the validator's consensus
// key, D10). Tests may use the forgeable fast mock for large randomized runs without forgers.
struct Crypto {
    std::function<Bytes(const Bytes& secret, const Bytes& payload)> sign;
    std::function<bool(const Bytes& public_key, const Bytes& payload, const Bytes& signature)> verify;
};
Crypto mldsa();
Crypto fastMock();  // signature = sha3(public key || payload); for honest-fault simulations only

Bytes encode(const Certificate& certificate);
Bytes encode(const Value& value);  // canonical: the value hash is its sha3; ring works by hash only
// A3.2 (N1): the inverses of the canonical encodings above, form only (no signature is checked).
// A ring-batch value comes back in its logged form (ring_works_dropped, the hashes kept); the wire
// codec attaches the works when a message carries them.
bool decode(const Bytes& data, Certificate& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, Value& out, const Limits& limits, std::string& error);
Hash256 valueHash(const Value& value);
Bytes voteSigningPayload(const std::string& network_id, const Hash256& set_digest, const Vote& vote);
Bytes proposalSigningPayload(const std::string& network_id, const Hash256& set_digest, const Proposal& proposal);
// A certificate verifies against the consensus keys (in validator order) and digest of the set
// active at its instance: a quorum of valid precommit signatures for its value.
bool verifyCertificate(const Certificate& certificate, const std::vector<Bytes>& keys, const Hash256& set_digest,
                       const std::string& network_id, const Crypto& crypto);

// A3.2 N4: what binds a sealed block to the certificate of its prime decision (catch-up by block files).
// The certificate signs the hash of the prime value (A3.1 note 3), and the value is the block's contents
// plus two things a block does not keep: the signed closing prime (journal data, D15; the block keeps
// its hash) and the certificate of the previous instance that the decided value embedded. With them a
// block fetched from anyone is checked against its certificate without re-executing anything.
struct Seal {
    Certificate certificate;            // of the prime decision (h, k) that sealed the block
    PrimeSubmission prime;              // the signed closing prime
    std::optional<Certificate> previous;  // as embedded in the decided value (always present after genesis)
};
// The prime value the certificate signed, rebuilt from the block and the seal.
Value sealedValue(const Block& block, const Seal& seal);
// The seal verifies against the consensus keys and digest of the set active at the block's height:
// its certificate is for that height, the rebuilt value hashes to what it signed, the closing prime is
// the block's (by its submission hash), and a quorum of the set signed it. On false, `error` says why.
bool checkSeal(const Block& block, const Seal& seal, const std::vector<Bytes>& keys, const Hash256& set_digest,
               const std::string& network_id, const Crypto& crypto, std::string& error);
Bytes encode(const Seal& seal);
bool decode(const Bytes& data, Seal& out, const Limits& limits, std::string& error);

}  // namespace consensus
}  // namespace primechain::next
