#pragma once
// T1a (docs/t1-plan.md, "The query socket"): the messages of a follower's local query socket,
// <data_dir>/query.sock. They use the N1 frame format (wire.hpp) with types 53-64, which are accepted only
// on the query socket (wire::kLocalQuery): the public port, validator links and the block-file port refuse
// them from the header (rule 7, as for every local-only message).
//
//   53 HISTORY_REQUEST      58 POOL_REQUEST         63 QUERY_ANSWER   (the request's type, then its answer)
//   54 ITEM_REQUEST         59 FACTOR_REQUEST       64 QUERY_REFUSED  (the request's type, then a reason)
//   55 BLOCK_REQUEST        60 PRATT_REQUEST
//   56 LATEST_REQUEST       61 VALIDATORS_REQUEST
//   57 REWARDS_REQUEST      62 QUERY_STATUS_REQUEST
//   65 NOTES_REQUEST (M2: open notes)
//
// Part of the shared library (rule 3): the follower answers with it, the wallet and explorer (T1b) ask
// with it. The answers are not proven (A4): they are trusted because the follower is the asker's own.
//
// Times are LOCAL and APPROXIMATE. Blocks carry no time (D9) and nothing here is consensus data: every
// time in these messages (the `local_time` of a block summary, the `from_local_time` / `to_local_time` of a
// REWARDS request and the `local_day` of its lines) is the unix time at which this follower applied the
// height, by its own clock. A follower that synced late has its sync times, not the mining times; two
// followers give different times for the same height; 0 is unknown (heights indexed by a rebuild or a
// repair that were never applied live). Never use them for anything but display and rough grouping.
#include "primechain_next/banks.hpp"
#include "primechain_next/notes.hpp"
#include "primechain_next/wire.hpp"

#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace primechain::next::query {

// Starting values (docs/t1-plan.md): 16 clients; a page is 100 entries by default, at most 1,000; answers
// up to 4 MB.
constexpr std::size_t kMaxClients = 16;
constexpr std::uint64_t kDefaultPage = 100;
constexpr std::uint64_t kMaxPage = 1000;
constexpr std::size_t kMaxAnswerBytes = 4u << 20;
constexpr std::size_t kMaxRequestBytes = 1024;
constexpr std::size_t kMaxReasonBytes = 256;

// An asset as a transfer names it: (ring, q, index); a main-chain prime p is (0, p, 0).
struct Asset {
    std::uint64_t ring{0};
    Integer q{0};
    std::uint32_t index{0};
    bool operator==(const Asset&) const = default;
};
bool operator<(const Asset& a, const Asset& b);
void encode(Writer& w, const Asset& a);
bool decode(Reader& r, Asset& a);
std::string assetText(const Asset& a);  // "p61" for the main-chain prime 61, "(ring, q, index)" otherwise

// One balance change of an address, as the index keeps it (events.ix holds exactly this encoding).
enum class EventKind : std::uint8_t {
    Sent = 1,
    Received = 2,
    Fee = 3,
    RangeReward = 4,
    PrimeReward = 5,
    Distribution = 6,
    RingDeposit = 7,
    RingRefund = 8,
    RingAward = 9
};
const char* eventKindName(EventKind kind);  // "sent", "received", "fee", "range-reward", ...
bool isReward(EventKind kind);              // range-reward, prime-reward, distribution, ring-award
enum class RefKind : std::uint8_t { None = 0, Item = 1, Range = 2, Prime = 3 };
struct Event {
    std::uint64_t height{0};
    Address address;
    Asset asset;
    bool negative{false};
    Amount amount;
    EventKind kind{EventKind::Sent};
    RefKind ref{RefKind::None};
    Hash256 item{};                    // RefKind::Item: the transfer, ring commit or ring reveal
    Integer start{0}, end{0};          // RefKind::Range: [start, end]; RefKind::Prime: end = the prime
    bool operator==(const Event&) const = default;
};
void encode(Writer& w, const Event& e);
bool decode(Reader& r, Event& e);

// The item kinds of txs.ix and of ITEM answers.
enum class ItemKind : std::uint8_t { Transfer = 1, Governance = 2, RingCommit = 3, RingPayee = 4, RingReveal = 5, Note = 6, Bank = 7 };
const char* itemKindName(ItemKind kind);

// A block's summary, as blocks.ix keeps it (plus the local time, which is not derived: see local_time).
struct BlockSummary {
    std::uint64_t height{0};
    Hash256 hash{};
    // LOCAL, APPROXIMATE: unix seconds at which this follower applied the block, by its own clock (0: unknown).
    // Blocks carry no time; this is not chain data and differs between followers (see the top of this file).
    std::uint64_t local_time{0};
    Integer prime{0};
    Address provider;       // empty for the genesis seeds
    std::uint64_t ranges{0}, transfers{0}, governance{0}, ring_commits{0}, ring_payees{0}, ring_reveals{0}, ring_blocks{0};
    bool has_span{false};   // the range span [span_start, span_end] (none: a block without ranges)
    Integer span_start{0}, span_end{0};
    bool operator==(const BlockSummary&) const = default;
};
void encode(Writer& w, const BlockSummary& b);
bool decode(Reader& r, BlockSummary& b);

// ---------------------------------------------------------------- requests (types 53-62)

struct HistoryRequest {  // events of an address, newest first, with a running balance
    Address address;
    std::optional<Asset> asset;  // none: every asset
    std::uint64_t from_height{0};  // events at heights <= from_height (0: up to the tip)
    std::uint64_t before{0};       // a cursor from a previous answer (next_before); 0: from the newest
    std::uint64_t page{0};         // 0: kDefaultPage; at most kMaxPage
    bool operator==(const HistoryRequest&) const = default;
};
struct ItemRequest {
    Hash256 hash{};
    bool operator==(const ItemRequest&) const = default;
};
struct BlockRequest {
    std::optional<std::uint64_t> height;  // by height when set, else by hash
    Hash256 hash{};
    bool full{false};                     // the full block (and its ring batch), not only its summary
    bool operator==(const BlockRequest&) const = default;
};
struct LatestRequest {
    std::uint64_t count{0};  // 0: kDefaultPage; at most kMaxPage
    bool operator==(const LatestRequest&) const = default;
};
struct RewardsRequest {
    Address address;
    // LOCAL, APPROXIMATE: bounds on the follower's local apply times (unix seconds, inclusive; 0: open). A
    // bounded request leaves out heights without a local time.
    std::uint64_t from_local_time{0}, to_local_time{0};
    bool operator==(const RewardsRequest&) const = default;
};
struct PoolRequest {
    bool operator==(const PoolRequest&) const = default;
};
struct FactorRequest {
    Integer n{0};
    bool operator==(const FactorRequest&) const = default;
};
struct PrattRequest {
    Integer p{0};
    bool operator==(const PrattRequest&) const = default;
};
struct ValidatorsRequest {
    bool operator==(const ValidatorsRequest&) const = default;
};
struct StatusRequest {
    bool operator==(const StatusRequest&) const = default;
};
// M2 (type 65): one note by its ID (note set), else the open notes an address issued, holds or answers for
// with recourse (address set), else every open note; in ID order, after `after` (a cursor: the last ID of
// the previous page), at most kDefaultPage notes or 2 MB per page.
struct NotesRequest {
    Address address;
    Hash256 note{};
    Hash256 after{};
    bool operator==(const NotesRequest&) const = default;
};
// M3 (type 66): one bank (bank set) or every bank, in ID order after `after`, at most kDefaultPage; with
// `address` set, also that address's deposits at each bank and the pending redemptions it made or is paid by.
// With `bank` set, `after` pages that bank's redemptions instead; with `redemption` set too, only that one.
struct BanksRequest {
    Hash256 bank{};
    Address address;
    Hash256 after{};
    Hash256 redemption{};
    bool operator==(const BanksRequest&) const = default;
};
// T4 (type 67): the rings by number, after `after` (0: from the first), at most kDefaultPage per page.
struct RingsRequest {
    std::uint64_t after{0};
    bool operator==(const RingsRequest&) const = default;
};
// Puzzles part 1 (type 69): the protocol puzzles, by ID after `after` (zero: from the first), at most kDefaultPage.
struct PuzzlesRequest {
    Hash256 after{};
    bool operator==(const PuzzlesRequest&) const = default;
};
// In type order: alternative i is type 53 + i for i <= 9; NotesRequest (alternative 10) is type 65,
// BanksRequest (alternative 11) type 66, RingsRequest (12) type 67, PuzzlesRequest (13) type 69.
using Request = std::variant<HistoryRequest, ItemRequest, BlockRequest, LatestRequest, RewardsRequest, PoolRequest,
                             FactorRequest, PrattRequest, ValidatorsRequest, StatusRequest, NotesRequest, BanksRequest,
                             RingsRequest, PuzzlesRequest>;
wire::Type typeOf(const Request& request);
bool isRequestType(std::uint8_t type);
Bytes encodeRequest(const Request& request);
bool decodeRequest(wire::Type type, const Bytes& body, Request& out, std::string& error);

// ---------------------------------------------------------------- answers (QUERY_ANSWER, type 63)

struct HistoryEntry {
    Event event;
    Amount balance;  // the address's balance in the event's asset just after the event
    Bytes memo;      // the transfer's memo (T1-0), for an event of a transfer
    bool operator==(const HistoryEntry&) const = default;
};
struct HistoryAnswer {
    std::uint64_t index_height{0};
    std::vector<HistoryEntry> entries;  // newest first
    bool more{false};
    std::uint64_t next_before{0};       // the cursor for the next (older) page
    bool operator==(const HistoryAnswer&) const = default;
};
struct ItemAnswer {
    Hash256 hash{};
    ItemKind kind{ItemKind::Transfer};
    std::uint64_t height{0};
    std::uint64_t position{0};  // its index in its list (the block's transfers, ..., the ring batch's reveals)
    Bytes item;                 // its canonical encoding
    Bytes memo;                 // a transfer's memo (T1-0)
    std::vector<Event> events;  // the balance changes it caused
    // Bank drill fix 1: included as refused (it paid its fee and used its nonce, nothing else), and why, as the
    // follower's replay found it. Encoded after the events only when refused.
    bool refused{false};
    std::string reason;
    bool operator==(const ItemAnswer&) const = default;
};
struct BlockAnswer {
    BlockSummary summary;
    bool full{false};
    Bytes block;                     // full: its canonical encoding
    std::optional<Bytes> ring_batch; // full: the ring batch applied before it, if any
    bool operator==(const BlockAnswer&) const = default;
};
struct LatestAnswer {
    std::vector<BlockSummary> blocks;  // newest first
    bool operator==(const LatestAnswer&) const = default;
};
struct RewardLine {
    // LOCAL, APPROXIMATE: the unix day (local_time / 86,400) of the follower's apply time; in totals 0; heights
    // without a local time are in day 0.
    std::uint64_t local_day{0};
    EventKind kind{EventKind::RangeReward};
    Amount total;          // micro-units, summed over assets (each main-chain prime is its own asset)
    std::uint64_t count{0};
    bool operator==(const RewardLine&) const = default;
};
struct RewardsAnswer {
    std::vector<RewardLine> days;    // by local day, then kind (local, approximate: see RewardLine::local_day)
    std::vector<RewardLine> totals;  // by kind
    bool operator==(const RewardsAnswer&) const = default;
};
struct PoolEntry {
    Asset asset;
    Amount amount;
    bool operator==(const PoolEntry&) const = default;
};
struct PoolAnswer {
    std::vector<PoolEntry> pool;           // the fee pool per asset
    std::uint64_t epoch_length{0};         // parameter in force
    std::uint64_t last_distribution{0};    // the last height that ended an epoch (0: none yet)
    std::vector<Event> last_payouts;       // the distribution events of that height
    std::uint64_t next_distribution{0};
    bool operator==(const PoolAnswer&) const = default;
};
struct FactorStep {  // a recorded divisor: d divides m, from the range accepted in block `height`
    Integer m{0}, d{0};
    std::uint64_t height{0};
    bool operator==(const FactorStep&) const = default;
};
struct FactorAnswer {
    Integer n{0};
    bool prime{false};                                     // n is a prime of the chain
    std::vector<std::pair<Integer, std::uint64_t>> factors;  // prime, exponent; increasing
    std::vector<FactorStep> steps;                          // the divisor chain, in the order used
    bool operator==(const FactorAnswer&) const = default;
};
struct PrattNode {
    Integer p{0};
    Integer witness{0};                                     // a: a^(p-1) = 1 and a^((p-1)/q) != 1 mod p
    std::vector<std::pair<Integer, std::uint64_t>> factors;  // p - 1 = product of q^e (empty for p = 2)
    std::uint64_t height{0};                                // the block that closed with p (1 and 2: genesis seeds)
    bool operator==(const PrattNode&) const = default;
};
struct PrattAnswer {
    Integer p{0};
    std::vector<PrattNode> nodes;  // every prime of the certificate once, increasing; the last is p
    bool operator==(const PrattAnswer&) const = default;
};
// A complete check of a Pratt certificate (every node, every factor has its node, the last node is p).
bool verifyPratt(const PrattAnswer& answer, std::string& error);
struct ValidatorEntry {
    std::string key_id;  // keyId(consensus key)
    Address payout;
    bool operator==(const ValidatorEntry&) const = default;
};
struct ProposalEntry {
    Hash256 id{};
    std::uint8_t kind{0};  // GovernanceKind
    std::uint64_t effective_height{0}, expiry_height{0};
    std::uint64_t votes{0}, quorum{0};
    bool scheduled{false};
    bool operator==(const ProposalEntry&) const = default;
};
struct ValidatorsAnswer {
    std::vector<ValidatorEntry> validators;
    Hash256 set_digest{};
    std::uint64_t epoch_length{0}, epoch{0};  // epoch = height / epoch_length (D17)
    std::vector<ProposalEntry> proposals;     // pending (with votes on chain), then scheduled
    bool operator==(const ValidatorsAnswer&) const = default;
};
struct StatusAnswer {
    Bytes status;                 // the body of a STATUS message (wire::Status), as on the public port
    std::uint64_t index_height{0};
    std::uint64_t index_bytes{0};  // the four index files
    std::uint64_t memory_bytes{0}; // the offsets kept in memory (docs/t1-plan.md: an on-disk index at 50 MB)
    std::string stopped;           // why indexing stopped (empty: it runs)
    bool operator==(const StatusAnswer&) const = default;
};
struct NoteEntry {
    Hash256 id{};
    Note note;
    bool account_lien{false};   // account liens (2026-12-13): the issuer's address is arrested while it is overdue
    bool operator==(const NoteEntry&) const = default;
};
struct NotesAnswer {
    std::uint64_t height{0};       // the chain height the notes are at (overdue is computed against it)
    std::vector<NoteEntry> notes;  // in ID order
    bool more{false};              // more matched: ask again with after = the last ID
    bool operator==(const NotesAnswer&) const = default;
};
struct BankEntry {
    Hash256 id{};
    std::string name;
    std::uint64_t registered{0};
    bool active{false};                              // at the answer's height: passed its activation checks and not frozen
    bool frozen{false};
    std::uint64_t frozen_at{0};
    std::vector<std::pair<Address, Amount>> owners;  // shares
    std::vector<BankRoleAddress> roles;
    Address reserve;                                 // the keyless reserve account (its balance: ACCOUNT_REQUEST)
    Amount deposits;                                 // every customer's sight deposits together
    std::uint64_t customers{0};
    Amount deposit;                                  // the asked address's deposits here (0 without an address)
    std::uint64_t rate{0};                           // yearly deposit rate, basis points
    std::uint64_t next_rate{0};                      // an announced cut ...
    std::uint64_t next_rate_at{0};                   // ... from this block (0: none)
    Amount fed_shares;                               // paid in to the Fed fund
    bool reserve_short{false};                       // below rho with nothing to fill it: no deposits
    std::vector<std::pair<std::uint64_t, FxPosition>> fx;  // the FX desk: per currency, bought and sold
    std::uint64_t fx_disputes{0};                    // disputes of its filled FX trades
    std::uint64_t fx_claims{0};                      // disputes with no locked trade (unverified)
    std::string endpoint;                            // the bank's service (reference-bank.md); empty: none
    Bytes service_key;
    bool operator==(const BankEntry&) const = default;
};
struct RedemptionEntry {
    Hash256 id{};
    Redemption redemption;
    bool operator==(const RedemptionEntry&) const = default;
};
struct LoanEntry {
    Hash256 id{};
    FedLoan loan;
    bool operator==(const LoanEntry&) const = default;
};
struct FxLockEntry {
    Hash256 id{};
    FxLock lock;
    bool operator==(const FxLockEntry&) const = default;
};
struct BanksAnswer {
    std::uint64_t height{0};
    std::uint64_t discount_rate{0};             // basis points a year, for a loan made in the next block
    std::uint64_t interbank_rate{0};            // the median of the latest bank-to-bank notes (0 also without samples)
    std::vector<LoanEntry> loans;               // open Fed loans of the banks listed (at most a page)
    std::vector<BankEntry> banks;               // in ID order
    std::vector<RedemptionEntry> redemptions;   // pending, of the banks listed (the address's, if one was asked)
    bool more{false};                           // more: ask again with after = the last bank (or, for one bank, redemption) ID
    std::vector<std::pair<std::uint64_t, Amount>> fx_prices;  // per currency, the valuation price (primes per whole coin)
    std::vector<FxLockEntry> fx_locks;          // open locked FX trades of the banks listed (at most a page)
    std::uint64_t interbank_samples{0};         // samples behind interbank_rate (0: none yet; an optional trailing field)
    bool operator==(const BanksAnswer&) const = default;
};
struct RingInfo {
    std::uint64_t number{0};
    Hash256 ring_id{};
    Integer d;                  // the discriminant (negative for imaginary rings)
    Address founder;
    Address payee;              // at the answer's height
    std::uint64_t opened{0};
    Integer frontier;           // the last main-chain prime with a row (0: none yet)
    bool paused{false};
    Hash256 lien_note{};        // ring mortgages: the note the ring secures (zero: not pledged)
    std::uint64_t lien_grace{0};
    Address lien_owner;
    Hash256 diverted_note{};    // account liens: the income goes to this note's holder (zero: not diverted)
    Address diverted_owner;     // the arrested payee, who gets the income back
    std::uint64_t auction_end{0};   // ring mortgages, part 2: at auction until the end of this block (0: none)
    Address auction_best;           // the best bidder (the lender's credit bid until someone bids more)
    Amount auction_amount;          // the best bid
    bool part2{false};              // pledged by a version 3 issue (30-day grace, auction)
    bool operator==(const RingInfo&) const = default;
};
struct RingsAnswer {
    std::uint64_t height{0};
    std::uint64_t open_commits{0};  // commits not settled yet
    std::vector<RingInfo> rings;    // by number
    bool more{false};               // more: ask again with after = the last number
    bool operator==(const RingsAnswer&) const = default;
};
struct PuzzleInfo {
    Hash256 id{};
    Puzzle puzzle;              // spec, status, h, winner and answer, open commits
    Amount vault;               // main-chain units in the puzzle's vault now
    bool operator==(const PuzzleInfo&) const = default;
};
struct PuzzlesAnswer {
    std::uint64_t height{0};
    std::vector<PuzzleInfo> puzzles;  // by ID
    bool more{false};                 // more: ask again with after = the last ID
    bool operator==(const PuzzlesAnswer&) const = default;
};
// In the order of the requests: alternative i answers type 53 + i (NotesAnswer: 65, BanksAnswer: 66, RingsAnswer: 67,
// PuzzlesAnswer: 69).
using Answer = std::variant<HistoryAnswer, ItemAnswer, BlockAnswer, LatestAnswer, RewardsAnswer, PoolAnswer, FactorAnswer,
                            PrattAnswer, ValidatorsAnswer, StatusAnswer, NotesAnswer, BanksAnswer, RingsAnswer,
                            PuzzlesAnswer>;
wire::Type requestTypeOf(const Answer& answer);
Bytes encodeAnswer(const Answer& answer);  // the QUERY_ANSWER body: the request's type, then the answer
bool decodeAnswer(const Bytes& body, Answer& out, std::string& error);

// QUERY_REFUSED (type 64): the request's type and why.
struct Refused {
    std::uint8_t request{0};
    std::string reason;  // at most kMaxReasonBytes
    bool operator==(const Refused&) const = default;
};
Bytes encodeRefused(const Refused& refused);
bool decodeRefused(const Bytes& body, Refused& out, std::string& error);

// The context of the query socket (side wire::kLocalQuery): frames are checked with wire::checkHeader.
wire::Context queryContext(const std::string& network_id);
// A whole frame for the query socket (encodeFrame does not take these types: they are not wire::Message).
bool frame(wire::Type type, const Bytes& body, const std::string& network_id, Bytes& out, std::string& error);

}  // namespace primechain::next::query
