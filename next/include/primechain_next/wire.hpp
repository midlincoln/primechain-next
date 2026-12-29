#pragma once
// A3.2 N1: the wire format (docs/wire-format.md). One frame per message:
//
//   length (4 bytes, big-endian: the bytes after it) | version (1) | network tag (8) | type (1) | body
//
// The body of each type is the existing canonical encoding of the object where one exists (blocks,
// submissions, ring records, consensus values and certificates); the codec only adds the framing and
// the few fields a message needs around them. Every check that can be made from the 14 header bytes
// (length, version, network, type, side, size limit of the type) is made before the body is read,
// and the codec never checks a signature: a refused frame costs no signature check (rule 1).
//
// Part of the shared library (rule 3): validator, miner and wallet programs use the same codec.
// No sockets here; the side table (rule 7) is data for N2/N3 to enforce.
#include "primechain_next/consensus_messages.hpp"
#include "primechain_next/parameters.hpp"

#include <array>
#include <optional>
#include <variant>

namespace primechain::next::wire {

constexpr std::uint8_t kWireVersion = 1;
constexpr std::size_t kLengthBytes = 4;
constexpr std::size_t kNetworkTagBytes = 8;
constexpr std::size_t kHeaderBytes = kLengthBytes + 1 + kNetworkTagBytes + 1;  // 14
constexpr std::size_t kHeaderTail = kHeaderBytes - kLengthBytes;                // counted in the length

using NetworkTag = std::array<std::uint8_t, kNetworkTagBytes>;
// First 8 bytes of sha3(text("primechain-next/network") || text(network_id)). Only a filter against
// misdirected traffic; the handshake exchanges the full network ID and genesis hash (F12, N2).
NetworkTag networkTag(const std::string& network_id);

// Message types. Stable numbers: never renumber, never reuse.
enum class Type : std::uint8_t {
    // consensus (validator links only)
    Proposal = 1,
    Vote = 2,
    Decision = 3,
    SyncRequest = 4,  // decisions from instance (h, k) on (recent window, A3.1)
    // validator-link handshake (A3.2 N2, F12): the first two frames each side sends on a link
    Hello = 5,
    Auth = 6,
    // catch-up by height (N4): blocks with their ring batch and certificates, in chunks
    BlocksRequest = 16,
    BlocksChunk = 17,
    // submissions (public port; validators also relay them to each other)
    Range = 32,
    Prime = 33,
    Transfer = 34,
    Governance = 35,  // governance votes and ready messages (GovernanceTx)
    RingCommit = 36,
    RingPayee = 37,
    RingReveal = 38,
    RingWork = 39,
    Note = 40,  // M2: NOTE_ISSUE, NOTE_ENDORSE, NOTE_PAY (NoteTx)
    Bank = 41,  // M3: BANK_FOUND, redemptions, settlements, reserve moves (BankTx)
    Puzzle = 42,  // puzzles part 1: commits and reveals (PuzzleTx)
    Cash = 43,    // cash step 3: a buy, or a spend with its proof (CashSubmission)
    // status and replies
    StatusRequest = 48,
    Status = 49,
    SubmissionResult = 50,
    // A3.2 N3 (proposed): a wallet's balance query on the public port. The answer is not proven (the
    // proof-carrying query API is A4); a wallet should ask more than one validator.
    AccountRequest = 51,
    Account = 52,
    AccountPageRequest = 68,  // the account from a cursor (issue #2); answered with ACCOUNT
    // T1a: a follower's local query socket (<data_dir>/query.sock, side kLocalQuery only; query.hpp).
    // Not wire::Message alternatives: query.hpp encodes and decodes their bodies.
    HistoryRequest = 53,
    ItemRequest = 54,
    BlockRequest = 55,
    LatestRequest = 56,
    RewardsRequest = 57,
    PoolRequest = 58,
    FactorRequest = 59,
    PrattRequest = 60,
    ValidatorsRequest = 61,
    QueryStatusRequest = 62,
    QueryAnswer = 63,
    QueryRefused = 64,
    NotesRequest = 65,  // M2: the open notes of an address, or one note
    BanksRequest = 66,  // M3: the banks, an address's deposits and redemptions
    RingsRequest = 67,  // T4: the open rings (number, D, payee, mined up to)
    PuzzlesRequest = 69,  // puzzles part 1: the protocol puzzles (local query; 68 is ACCOUNT_PAGE_REQUEST)
    // Light mode (docs/light-mode.md): one protocol puzzle per answer, on the public port.
    PuzzleRequest = 70,
    PuzzlePage = 71,
    // Cash step 3: the cash state for wallets, on the public port.
    CashRequest = 72,
    CashPage = 73,
    // The bank protocol, phase 1 (bank_protocol.hpp; reference-bank.md): a bank's own service, side kBankService
    // only. Not wire::Message alternatives: bank_protocol.hpp encodes and decodes their bodies.
    BankHelloRequest = 80,
    BankHello = 81,
    BankPricesRequest = 82,
    BankPrices = 83,
    BankQuoteRequest = 84,
    BankQuote = 85,
    BankFxOrder = 86,
    BankOrderAck = 87,
    BankOrderStatusRequest = 88,
    BankOrderStatus = 89,
    BankRefused = 90,
};
constexpr std::uint8_t kFirstQueryType = 53, kLastQueryType = 67;
constexpr std::uint8_t kPuzzlesQueryType = 69;  // a local query type outside 53-67
inline bool isLocalQueryType(std::uint8_t t) { return (t >= kFirstQueryType && t <= kLastQueryType) || t == kPuzzlesQueryType; }
constexpr std::uint8_t kFirstBankType = 80, kLastBankType = 90;

// Where a type is accepted (rule 7), as a bit set. A frame of a type not allowed on the side it
// arrived on is refused from its header.
enum Side : std::uint8_t {
    kValidatorLink = 1,  // port 9340: authenticated validator links
    kPublicPort = 2,     // port 9339: miners, wallets, anyone
    kBlockFiles = 4,     // port 9341: block files (catch-up by height)
    kLocalQuery = 8,     // T1a: a follower's query socket, <data_dir>/query.sock (local only, rule 7)
    kBankService = 16,   // a bank's own service (the endpoint in its bank record): never a validator's port
};

// Where a type's body limit comes from (D20: protocol parameters, by number in
// docs/protocol-parameters.md), or a fixed bound for small fixed-shape messages (an encoding bound,
// not a parameter).
enum class LimitSource : std::uint8_t {
    Fixed,
    MessageBytes,           // [15] public message size
    MiningMessageBytes,     // [34] a RING_WORK
    RevealBytes,            // [29] certificate size plus kRevealOverhead
    ValidatorMessageBytes,  // [72] proposal, decision
    ChunkBytes,             // A3.2 N4: a catch-up chunk; [72] on validator links, maxHeightBytes on block files
};
constexpr std::size_t kRevealOverhead = 512;  // a reveal's fields besides its certificate (as for [35])
// A PUZZLE_PAGE: the puzzle's spec (at most 64 KB in its table encoding, model.cpp), the page fields and
// the puzzle's state (1,024), and its open commits (kMaxPuzzleCommits, each at most
// 10 + 10 + 258 + 32 + 74 + 19 + 1 bytes).
constexpr std::size_t kPuzzlePageBytes = (64u << 10) + 1024 + kMaxPuzzleCommits * 404;
// Cash step 3 (memory audit finding 5): a CASH_PAGE holds at most kCashPageKinds kinds (each with its
// 100 roots) or kCashPageLeaves leaves. The limit is twice the largest page: decoding holds the frame and
// the decoded digests at once (the decode-peak rule of the wire tests).
constexpr std::size_t kCashPageKinds = 16, kCashPageLeaves = 2048;  // under the reveal, the largest public frame
constexpr std::size_t kCashPageBytes = 2 * (kCashPageKinds * (kCashRecentRoots * 32 + 128) + kCashPageLeaves * 32) + 1024;

struct TypeInfo {
    Type type;
    const char* name;
    std::uint8_t sides;
    LimitSource source;
    std::uint32_t fixed_limit;  // LimitSource::Fixed only
};
const std::vector<TypeInfo>& typeTable();
const TypeInfo* typeInfo(std::uint8_t type);  // nullptr for an unknown type

// Body size limits per type, from the parameter values in force.
struct BodyLimits {
    std::array<std::uint32_t, 256> body{};  // 0 for unknown types
    std::uint32_t max_body{0};              // over the types allowed on the context's side
};

// What a receiver (or sender) knows before reading a frame: its network, the side the frame
// arrives on (exactly one Side bit), and the limits in force.
struct Context {
    std::string network_id;
    NetworkTag tag{};
    std::uint8_t side{kValidatorLink};
    BodyLimits limits;
    Limits decode_limits;  // hard decoder bounds (model.hpp)
};
// Throws std::invalid_argument for a side that is not exactly one Side bit, or values missing a
// parameter the limits come from. The decoder bounds per block (Limits::max_block_items and
// max_block_ranges) come from parameters 8 and 73.
Context makeContext(const std::string& network_id, std::uint8_t side, const ParameterValues& values);
// A3.2 N2: the context of a node whose next block is `next_height`. For one block after a vote
// changes a limit, each limit is the larger of the values in force at next_height and at
// next_height - 1, so a peer a block behind or ahead is not refused for a frame sized by its own tip.
ParameterValues transitionValues(const ParameterTable& table, std::uint64_t next_height);
Context makeContext(const std::string& network_id, std::uint8_t side, const ParameterTable& table,
                    std::uint64_t next_height);
// A3.2 N4: the largest encoding of one valid height in a BLOCKS_CHUNK (its block, ring batch and seal),
// from the parameters in force: [73] ranges of [3] divisors of [4]-byte integers, one new key per range
// and the prime, the prime's contents (at most [72], as every valid value), a ring batch of [35], a
// closing prime of [15] and three certificates of at most kMaxCertificateBytes. On the block-file side a
// chunk may be this large, so any single valid height always fits one frame (the open item from N2);
// validator links keep [72].
constexpr std::uint64_t kMaxCertificateBytes = 1u << 20;  // 128 signatures of 8 KB (Limits::max_signature_bytes)
std::uint64_t maxHeightBytes(const ParameterValues& values);

// ---------------------------------------------------------------- messages without a canonical encoding yet

struct BlocksRequest {  // heights from_height .. from_height + max_count - 1; the server may send fewer
    std::uint64_t from_height{0};
    std::uint64_t max_count{0};
    bool operator==(const BlocksRequest&) const = default;
};

// A3.2 N4: one height: its block, the ring batch applied before it (if any), and the seal of its prime
// decision when the server keeps it (every height of its recent window, and the permanent checkpoints
// and validator-set changes, A3-3). A height without a seal is vouched for by the next one that has a
// seal, through the hash chain (A3-3: one certified block vouches for its whole history).
struct ChainItem {
    Block block;
    std::optional<RingBatch> ring_batch;
    std::optional<consensus::Seal> seal;
};

struct BlocksChunk {  // consecutive heights from from_height; empty = nothing at or after it
    std::uint64_t from_height{0};
    std::vector<ChainItem> items;
};

struct StatusRequest {
    bool operator==(const StatusRequest&) const = default;
};

struct Status {
    std::uint64_t protocol_version{kWireVersion};
    Hash256 genesis{};               // hash of the genesis block
    std::uint64_t height{0};         // last finalized block
    Hash256 tip{};                   // its hash
    consensus::InstanceId instance;  // open instance
    std::uint64_t round{0};
    std::string build;               // build commit (F12), at most 64 bytes
    // A3.2 N3: what a miner needs to build the next range or prime (main-chain integers, at most 64 bytes)
    Integer chain_frontier{0};       // the last prime on the chain
    Integer accepted_frontier{0};    // the last composite accepted in the open block
    // Curve work for the open block (docs/curve-work.md): parameters [99] and [100] at its height
    std::uint64_t curve_bits{0};
    std::uint64_t curve_items{0};
    bool operator==(const Status&) const = default;
};

enum class ResultCode : std::uint8_t { Accepted = 1, Refused = 2, Busy = 3 };
struct SubmissionResult {  // the reply to a submission on the public port
    Hash256 submission{};  // sha3 of the submission's frame body
    ResultCode code{ResultCode::Accepted};
    std::string reason;    // at most 256 bytes
    bool operator==(const SubmissionResult&) const = default;
};

// A3.2 N3 (proposed): an account's state at the validator's tip, unproven (A4 brings proofs).
// ACCOUNT_PAGE_REQUEST: the same query from a cursor. The answer (ACCOUNT) lists only the holdings
// after it, in asset order. A client that gets truncated = 1 asks again from its last holding
// (Connection::account does this). A separate type, so ACCOUNT_REQUEST stays as it was.
struct AccountCursor {
    std::uint64_t ring{0};
    Integer asset{0};
    std::uint32_t index{0};
    bool operator==(const AccountCursor&) const = default;
};
struct AccountRequest {
    Address address;  // at most 256 bytes
    bool operator==(const AccountRequest&) const = default;
};
struct AccountPageRequest {
    Address address;
    AccountCursor after;
    bool operator==(const AccountPageRequest&) const = default;
};
struct AccountHolding {  // one asset (ring, asset, index) as in a transfer, and the amount owned
    std::uint64_t ring{0};
    Integer asset{0};
    std::uint32_t index{0};
    Amount amount;
    bool operator==(const AccountHolding&) const = default;
};
constexpr std::size_t kMaxHoldings = 1000;  // per ACCOUNT; more are cut off (truncated = 1)
struct Account {
    Address address;
    std::uint64_t height{0};
    Hash256 tip{};
    std::uint64_t nonce{0};      // the last nonce used (the next transfer uses nonce + 1)
    bool key_registered{false};  // a transfer may leave its public key out once registered
    bool truncated{false};
    std::vector<AccountHolding> holdings;  // in asset order (after the request's cursor), at most kMaxHoldings
    std::uint64_t piece_fee{0};  // the least fee for each piece (parameter 5), so that a wallet can work out a fee
    bool operator==(const Account&) const = default;
};

// Light mode (docs/light-mode.md): the protocol puzzles on the public port, one per answer, from the
// validator's state at its tip, unproven (A4). PUZZLE_REQUEST asks for the first puzzle after `after`
// (zero: the first). PUZZLE_PAGE carries it, or found = 0 when there is none after it; `more` says
// whether another follows. The same content as the follower's PUZZLES answer (query.hpp).
struct PuzzleRequest {
    Hash256 after{};
    bool operator==(const PuzzleRequest&) const = default;
};
struct PuzzlePage {
    std::uint64_t height{0};
    Hash256 tip{};
    bool found{false};
    Hash256 id{};
    Puzzle puzzle;   // when found
    Amount vault;    // main-chain units in the puzzle's vault now (when found)
    bool more{false};
    bool operator==(const PuzzlePage&) const = default;
};

// Cash step 3: the cash state for wallets, from the validator's state at its tip, unproven (A4).
//   Kinds     - the kinds after (series, denomination) (zero: from the first), with their recent roots;
//   Leaves    - the leaves of one kind from index `from` (a wallet asks range after range; it never asks
//               for the path of its own note);
//   Nullifier - whether a nullifier is recorded;
//   Claim     - whether the kind is closed, how far its claims are, and the claim on the note at place `from`.
enum class CashQuery : std::uint8_t { Kinds = 1, Leaves = 2, Nullifier = 3, Claim = 4 };
struct CashRequest {
    CashQuery what{CashQuery::Kinds};
    std::uint32_t series{0}, denomination{0};
    std::uint64_t from{0};
    CashDigest nullifier{};
    bool operator==(const CashRequest&) const = default;
};
struct CashKindInfo {
    std::uint32_t series{0}, denomination{0};
    CashRole role{CashRole::Value};
    std::uint64_t leaves{0}, spent{0};
    bool frozen{false};
    Amount vault;                      // main-chain units in the kind's vault now
    std::vector<CashDigest> roots;     // the recent roots, oldest first
    bool operator==(const CashKindInfo&) const = default;
};
struct CashClaimInfo {
    bool closed{false};
    std::uint64_t claim_end{0}, late_end{0}, claims{0}, paid{0};  // blocks; notes claimed and settled
    bool rated{false}, done{false};
    Amount rate, left;                 // per note; not paid out yet (both once rated)
    bool claimed{false}, settled{false};  // the note asked about
    Address payee;
    bool operator==(const CashClaimInfo&) const = default;
};
struct CashPage {
    std::uint64_t height{0};
    Hash256 tip{};
    CashQuery what{CashQuery::Kinds};
    std::vector<CashKindInfo> kinds;   // Kinds
    std::vector<CashDigest> leaves;    // Leaves
    bool spent{false};                 // Nullifier
    bool more{false};                  // Kinds, Leaves: another page follows
    CashClaimInfo claim;               // Claim (encoded only then)
    bool operator==(const CashPage&) const = default;
};

// A3.2 N2: the validator-link handshake (docs/validator-program.md). Each side sends HELLO first,
// then AUTH: its consensus-key signature over linkAuthPayload, which binds both sides' challenges
// and keys, the network ID and the genesis hash. Validator links only.
constexpr std::size_t kChallengeBytes = 32;
struct Hello {
    std::uint64_t protocol_version{kWireVersion};
    std::string network_id;   // in full (the frame's tag is only its first 8 bytes of a hash)
    Hash256 genesis{};        // the genesis hash (docs/validator-program.md)
    std::string build;        // build commit (F12), at most 64 bytes
    Bytes consensus_key;      // the sender's consensus public key (must be in the active set)
    Hash256 challenge{};      // 32 random bytes, for the other side to sign
    bool operator==(const Hello&) const = default;
};
struct Auth {
    Bytes signature;          // over linkAuthPayload(network, genesis, sender's Hello, receiver's Hello)
    bool operator==(const Auth&) const = default;
};
// What the sender of an AUTH signs: domain, network ID, genesis hash, the receiver's challenge, the
// sender's challenge, the sender's key, the receiver's key.
Bytes linkAuthPayload(const std::string& network_id, const Hash256& genesis, const Hello& signer, const Hello& receiver);

using Message = std::variant<consensus::Proposal, consensus::Vote, consensus::Decision, consensus::SyncRequest,
                             BlocksRequest, BlocksChunk, RangeSubmission, PrimeSubmission, Transfer, GovernanceTx,
                             RingCommit, RingPayee, RingReveal, RingWork, StatusRequest, Status, SubmissionResult,
                             Hello, Auth, AccountRequest, Account, NoteTx, BankTx, AccountPageRequest, PuzzleTx,
                             PuzzleRequest, PuzzlePage, CashSubmission, CashRequest, CashPage>;
Type typeOf(const Message& message);

// ---------------------------------------------------------------- frames

enum class Refusal : std::uint8_t {
    None = 0,
    Truncated,     // fewer bytes than the length says (or than a header)
    BadLength,     // length below the header
    Oversized,     // body above the limit of its type (or of every type on this side)
    BadVersion,    // unknown wire version
    WrongNetwork,  // network tag, or a network ID inside the body, not ours
    UnknownType,
    WrongSide,     // a type not accepted on this side (rule 7)
    BadBody,       // the body does not decode exactly
    TrailingBytes, // bytes after the frame (decodeFrame only)
};
const char* refusalName(Refusal refusal);

struct Header {
    std::uint32_t length{0};  // bytes after the length field
    std::uint8_t version{0};
    NetworkTag tag{};
    std::uint8_t type{0};
    std::uint32_t body_bytes{0};
};

// Streaming receive, in three steps (N2/N3 read exactly kLengthBytes, then the rest of the header,
// then body_bytes): each step refuses as early as it can.
Refusal checkLength(const std::uint8_t* first4, const Context& context, std::uint32_t& length);
Refusal checkHeader(const std::uint8_t* first14, const Context& context, Header& out);
Refusal decodeBody(const Header& header, const Bytes& body, const Context& context, Message& out, std::string& error);
// The three steps on a buffer holding exactly one frame (tests, tools).
Refusal decodeFrame(const Bytes& frame, const Context& context, Message& out, std::string& error);

Bytes encodeBody(const Message& message);
// A value as a proposal carries it: the canonical encoding, then its works if attached (the
// validator's durable state uses it for locked and valid values, N2).
Bytes encodeValue(const consensus::Value& value);
bool decodeValue(const Bytes& data, consensus::Value& out, const Limits& limits, std::string& error);
// Refuses (false) to frame a message its receiver would refuse for its size or side.
bool encodeFrame(const Message& message, const Context& context, Bytes& out, std::string& error);
// A3.2 N4: a body already encoded (a server builds BLOCKS_CHUNK bodies from the canonical bytes in its
// store, without decoding them), framed with the same refusals as encodeFrame.
bool frameBody(Type type, const Bytes& body, const Context& context, Bytes& out, std::string& error);
struct RawChainItem {  // the canonical encodings of a ChainItem's parts
    Bytes block;
    std::optional<Bytes> ring_batch;
    std::optional<Bytes> seal;
    std::size_t size() const { return block.size() + (ring_batch ? ring_batch->size() : 0) + (seal ? seal->size() : 0) + 32; }
};
Bytes encodeChunkBody(std::uint64_t from_height, const std::vector<RawChainItem>& items);  // = encodeBody(BlocksChunk)

}  // namespace primechain::next::wire
