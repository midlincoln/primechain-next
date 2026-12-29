#pragma once
// Data model for the PrimeChain Next main chain (design decisions D2, D4, D9, D10, D12).
#include "primechain_next/codec.hpp"
#include "primechain_next/curvework.hpp"

#include <array>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace primechain::next {

constexpr std::uint64_t kVersion1 = 1;
constexpr std::uint64_t kMaxRangeComposites = 1024;  // D4.6 hard bound (decoders); the voted limit is a parameter (D20)
constexpr std::uint64_t kMaxMemoBytes = 1024;        // T1-0 hard bound (decoders); the voted limit is parameter 80

// Decode limits; every decoder is bounded.
struct Limits {
    std::size_t max_integer_bytes{64};            // main-chain integers (D14)
    std::size_t max_certificate_integer_bytes{4096};  // certificate fields: rings, curves, landmarks
    std::size_t max_list{1u << 20};
    std::size_t max_text{256};
    std::size_t max_key_bytes{4096};
    std::size_t max_signature_bytes{8192};
    // A3.2 N2: per-block item counts, refused from a list's count when decoding a block or a prime
    // value, so a large frame cannot decode into many small objects. The wire layer sets them from
    // parameters 8 (transfers, and each of the governance, ring-commit and ring-payee lists) and 73
    // (ranges); elsewhere they default to max_list.
    std::size_t max_block_items{1u << 20};
    std::size_t max_block_ranges{1u << 20};
};

// A miner's claim that every integer in [start, end] is composite (D1, D2).
// Signature semantics (D4): signing [start, end] claims every composite in it, so any tail
// [s, end] with s >= start may be accepted and credited to the provider.
struct RangeSubmission {
    std::uint64_t version{kVersion1};
    std::string network_id;
    Hash256 anchor{};                 // hash of the chain tip the miner built on
    Integer start;
    Integer end;
    std::vector<Integer> divisors;    // one per integer in [start, end]
    Address provider;
    Bytes public_key;
    Bytes signature;
};

// The closing prime of a block (D2, D5): p and a Pratt witness a.
// D2 revised (testnet 2): a self-contained Pratt certificate. For a prime n >= 3: a witness a with
// a^(n-1) = 1 and a^((n-1)/q) != 1 (mod n) for every distinct prime factor q of n - 1, the factors
// listed ascending. Factors below kPrattSmall are checked by trial division; every larger factor has
// its own step, listed with the submission by strictly decreasing prime (checkPratt, pratt.hpp).
constexpr std::uint64_t kPrattSmall = 1u << 16;
constexpr std::size_t kMaxPrattSteps = 64;
constexpr std::size_t kMaxPrattFactors = 64;

struct PrattStep {
    Integer prime;
    Integer witness;
    std::vector<Integer> factors;  // distinct prime factors of prime - 1, ascending
    bool operator==(const PrattStep&) const = default;
};

struct PrimeSubmission {
    std::uint64_t version{kVersion1};
    std::string network_id;
    Hash256 anchor{};
    Integer prime;
    Integer witness;
    std::vector<Integer> factors;   // distinct prime factors of prime - 1, ascending
    std::vector<PrattStep> steps;   // certificates of the factors >= kPrattSmall (and theirs), decreasing
    Address provider;
    Bytes public_key;
    Bytes signature;
    std::vector<curvework::Item> curve_items;  // curve work (docs/curve-work.md): [100] items, empty while it is off
};

// Curve work in a submission and in a block: at most this many items (the hard bound of [100]), each
// with at most curvework::kMaxItemFactors factors.
constexpr std::size_t kMaxCurveItems = 16;

// A miner key registered for the first time in a block. Each key is stored once in the chain's
// lifetime; later submissions by the same address may omit the key.
struct KeyRecord {
    Address address;
    Bytes public_key;
};

// The accepted closing prime, as stored in a block. The miner's signature is journal data: the
// block keeps the evidence (p and its Pratt certificate), the attribution and the hash of the full signed
// submission, so an archived signature can always be matched against it.
struct AcceptedPrime {
    std::uint64_t version{kVersion1};
    Integer prime;
    Integer witness;
    std::vector<Integer> factors;   // the Pratt certificate, as in PrimeSubmission
    std::vector<PrattStep> steps;
    Address provider;
    Hash256 submission_hash{};
    std::vector<curvework::Item> curve_items;  // the curve work, kept as evidence like the certificate
};

// The accepted part of a range submission, as stored in a block. Range signatures are
// journal data; the block keeps the evidence, the attribution and the submission hash.
struct AcceptedRange {
    std::uint64_t version{kVersion1};
    Address provider;
    Integer accepted_start;
    Integer end;
    Hash256 submission_hash{};
    std::vector<Integer> divisors;    // one per integer in [accepted_start, end]
};

// D16: a transfer of labeled micro-units. User transactions keep their signatures in blocks
// (needed to replay balances); miner submissions do not (D15).
// B3.5: a transfer of version 2 may name ring primes: the asset is (ring, asset, index), where
// asset is the main-chain prime q below (ring-records section 1). Version 1 names main-chain primes
// only (ring and index 0) and keeps its encoding.
constexpr std::uint64_t kTransferVersionRings = 2;

struct TransferInput {
    Integer asset;
    Amount amount;
    std::uint64_t ring{0};    // version 2
    std::uint32_t index{0};   // version 2
};

struct TransferOutput {
    Integer asset;
    Amount amount;
    Address receiver;
    std::uint64_t ring{0};    // version 2
    std::uint32_t index{0};   // version 2
};

struct Transfer {
    std::uint64_t version{kVersion1};
    std::string network_id;
    Address sender;
    std::vector<TransferInput> inputs;    // strictly increasing asset order, one entry per asset
    std::vector<TransferOutput> outputs;  // several outputs allowed (bulk send), up to a policy cap
    Integer fee_asset;
    Amount fee;
    std::uint64_t nonce{0};               // per sender, exactly previous + 1 (first nonce is 1)
    Bytes public_key;                     // optional once the sender's key is registered (D15)
    Bytes signature;
    std::uint64_t fee_ring{0};            // version 2: the fee asset is (fee_ring, fee_asset, fee_index)
    std::uint32_t fee_index{0};
    // T1-0: a short public note (an invoice or customer number), signed with the rest. Encoded after
    // the fee as length-prefixed bytes; empty is the only "no memo" (one encoding: a zero length).
    // At most parameter 80 bytes; no meaning to the engine (UTF-8 by convention only).
    Bytes memo;
};

// D10/D18: a validator binds a hot consensus key to a cold payout address; both keys sign.
struct ValidatorRecord {
    std::uint64_t version{kVersion1};
    Bytes consensus_key;
    Address payout_address;
    Bytes payout_key;
    Bytes consensus_signature;
    Bytes payout_signature;
};

// A3-2: governance. A proposal is position-independent: it names its content, the heights at
// which it takes effect and expires, a sequence number and the validator set that votes on it,
// but nothing about the chain tip, so votes stay valid while the chain moves.
// B3.6 (R2): RingPause pauses or unpauses one ring after the notice; EmergencyPause pauses one ring
// (ring >= 1) or all rings (ring = 0) from the block after the one that completes the quorum.
enum class GovernanceKind : std::uint8_t {
    ParamChange = 1,
    ValidatorAdd = 2,
    ValidatorRemove = 3,
    RingPause = 4,
    EmergencyPause = 5,
    PuzzleOpen = 6,   // puzzles, part 1 (monetary-layer.md, "Puzzles and prizes")
    PuzzleClose = 7,
    CashSeriesOpen = 8,  // cash step 3: a new series of value or stamp notes, with its denominations
    CashFreeze = 9,      // cash step 3: freeze a kind at once, or unfreeze it after the notice
    CashClose = 10       // cash claims: close a frozen kind for good and open its claims (monetary-layer.md, "Claims")
};

// Cash step 3 (monetary-layer.md, "Wiring cash into the protocol" and "Cash step 3, the remaining
// details"; decided 2026-12-23). A kind is (series, denomination); the denomination is the note's value
// in micro-units, below the field prime p.
enum class CashRole : std::uint8_t { Value = 1, Stamp = 2 };
constexpr std::size_t kMaxCashDenominations = 8;    // in one series
constexpr std::size_t kCashRecentRoots = 100;       // roots kept per kind; a spend names one of them
constexpr std::size_t kMaxCashLeavesPerBlock = 8;   // notes bought in one block, all buys together
constexpr std::size_t kCashSpendsPerBlock = 2;      // one for any spend, one for redemptions only
constexpr std::size_t kCashPublicValues = 46;       // the spend circuit's (stark_spend.hpp)
constexpr std::size_t kMaxCashProofBytes = 256 * 1024;
// Cash claims (monetary-layer.md, "Claims on a closed kind").
constexpr std::size_t kMaxCashSealsPerTx = 16;
constexpr std::size_t kMaxCashSealTxPerBlock = 8;
constexpr std::size_t kMaxCashClaimsPerBlock = 64;    // claims taken in one block, and claims paid in one
constexpr std::size_t kMaxCashClaimLotsPerBlock = 512; // vault lots used up by claim payments in one block, about
constexpr std::uint64_t kCashSealBlocks = 1000;       // a sealed claim is opened within this many blocks
constexpr std::uint64_t kCashClaimSettle = 100;       // an opened claim is paid this many blocks later, at the earliest
constexpr std::uint64_t kMinCashClaimBlocks = 100, kMaxCashClaimBlocks = 10000000, kMaxCashLateBlocks = 100000000;
constexpr std::size_t kMaxCashTxPerBlock = kMaxCashLeavesPerBlock + kCashSpendsPerBlock + kMaxCashSealTxPerBlock + kMaxCashClaimsPerBlock;
struct CashSeriesSpec {
    std::uint32_t series{0};                    // the next series number (series count from 1)
    CashRole role{CashRole::Value};
    std::vector<std::uint32_t> denominations;   // increasing, each in 1 .. p - 1
    bool operator==(const CashSeriesSpec&) const = default;
};

// D20: one parameter changed from `old_value` (must be the value in force) to `new_value`.
struct ParameterChange {
    std::uint32_t id{0};
    u128 old_value{0};
    u128 new_value{0};
};

// Puzzles, part 1 (monetary-layer.md, "Puzzles, part 1"): a protocol puzzle opened by a validator vote.
// Check kind 1: the discrete log in F_p. p comes with a Pratt certificate whose witness is g, so g
// generates F_p*; h is derived when the puzzle opens (puzzleTarget). The prize moves from the Fed fund.
constexpr std::uint64_t kPuzzleDiscreteLog = 1;
// Check kind 2 (docs/puzzles-ec-check.md): the discrete log on y^2 = x^3 + a*x + b over F_p, p = 3 mod 4.
// G has prime order n (its own Pratt certificate) with n > 4*sqrt(p) + 1, so the curve has exactly n points
// and every point is a multiple of G; P is derived when the puzzle opens (puzzlePoint).
constexpr std::uint64_t kPuzzleEcLog = 2;
constexpr std::size_t kMaxOpenPuzzles = 16;        // puzzles open at once, at most
constexpr std::size_t kMaxPuzzleCommits = 64;      // open commits per puzzle, at most
constexpr std::uint64_t kPuzzleCommitLife = 100;   // blocks a commit waits for its reveal
constexpr std::uint64_t kMaxPuzzleRevealWindow = 100;
constexpr std::size_t kPuzzleSaltBytes = 32;
struct PuzzleSpec {
    std::uint64_t check{kPuzzleDiscreteLog};
    Integer p;                            // prime, at most the integer limit (64 bytes)
    Integer witness;                      // g: the Pratt witness of p, a generator of F_p*
    std::vector<Integer> factors;         // distinct prime factors of p - 1, ascending
    std::vector<PrattStep> steps;
    Amount prize;                         // micro-units of main-chain primes, from the Fed fund (> 0)
    Amount deposit;                       // with each commit (0 allowed), in one main-chain prime
    std::uint64_t reveal_window{3};       // blocks after the first valid reveal in which earlier commits may reveal
    Hash256 explanation{};                // sha3 of the explanation text (on the site)
    // Kind 2 only (empty for kind 1; encoded only when check is 2). witness/factors/steps above then
    // certify p only; g is G = (gx, gy).
    Integer a, b, gx, gy;
    Integer n;                            // the prime order of G
    Integer n_witness;
    std::vector<Integer> n_factors;
    std::vector<PrattStep> n_steps;
    bool operator==(const PuzzleSpec&) const = default;
};

struct GovernanceProposal {
    std::uint64_t version{kVersion1};
    std::string network_id;
    GovernanceKind kind{GovernanceKind::ParamChange};
    std::vector<ParameterChange> changes;  // ParamChange: increasing parameter ids
    ValidatorRecord validator;           // ValidatorAdd (binding signed by both keys, D10)
    Hash256 remove_key_hash{};           // ValidatorRemove: sha3 of the consensus key
    std::uint64_t ring{0};               // RingPause (>= 1); EmergencyPause (0 = all rings)
    bool pause{true};                    // RingPause: pause (true) or unpause (false)
    Hash256 evidence{};                  // EmergencyPause: hash of the fault report (nonzero), on chain
    PuzzleSpec puzzle;                   // PuzzleOpen
    Hash256 puzzle_id{};                 // PuzzleClose: the puzzle (the ID of its opening proposal)
    CashSeriesSpec cash_series;          // CashSeriesOpen
    std::uint32_t cash_kind_series{0};   // CashFreeze, CashClose: the kind
    std::uint32_t cash_kind_denomination{0};
    bool cash_freeze{true};              // CashFreeze: freeze (at once) or unfreeze (after the notice); evidence above
    std::uint64_t cash_claim_blocks{0};  // CashClose: blocks to claim before everyone is paid together; evidence above
    std::uint64_t cash_late_blocks{0};   // CashClose: blocks after that in which late claims are paid while money is left
    std::uint64_t effective_height{0};
    std::uint64_t expiry_height{0};      // votes are accepted only in blocks up to this height
    std::uint64_t sequence{0};
    Hash256 validator_set_digest{};      // the set whose votes count
};

// On-chain governance transaction: a validator's vote (signed with its consensus key), or the
// "ready" message of a validator being added (signed with its new consensus key, A3-3).
// DoubleVote (founder, 2026-12-28): proof that a validator signed two different votes for one step. Anyone may
// send it: the two signatures are the proof, the transaction itself is not signed. The validator is removed from
// the next block on, its key never comes back, and its unpaid pay is lost.
enum class GovernanceTxKind : std::uint8_t { Vote = 1, Ready = 2, DoubleVote = 3 };

struct DoubleVote {
    Hash256 set_digest{};                 // the validator set both votes were signed under
    std::uint64_t h{0}, k{0}, round{0};
    std::uint8_t phase{0};                // consensus::Phase
    std::optional<Hash256> first, second; // the two values (none: nil), first < second
    Bytes first_signature, second_signature;
    bool operator==(const DoubleVote&) const = default;
};

struct GovernanceTx {
    std::uint64_t version{kVersion1};
    GovernanceTxKind kind{GovernanceTxKind::Vote};
    GovernanceProposal proposal;          // DoubleVote: only its network_id
    Bytes signer_key;                     // DoubleVote: the key of the validator that signed twice
    Bytes signature;                      // DoubleVote: empty
    DoubleVote proof;                     // DoubleVote only
};

// B3.4: opening rings (docs/ring-records.md section 2, rings-design.md R5). Hard decoder bound for
// the certificate bytes of a reveal; the voted limit is parameter CertificateBytes ([29]).
constexpr std::size_t kMaxCertificateBytes = 64u << 20;
constexpr std::size_t kRingSaltBytes = 32;  // proposed: a fixed 32-byte salt

// RING_COMMIT (main-block transaction): a sealed claim on a ring not yet named. The deposit
// leaves the discoverer and is held by nobody until the reveal (refund) or expiry (fee pool).
// commitment = ringCommitment(network, discoverer, salt, certificateHash(type, version, bytes)).
struct RingCommit {
    std::uint64_t version{kVersion1};
    std::string network_id;
    Address discoverer;
    Hash256 commitment{};
    Integer deposit_asset;                // a main-chain prime
    Amount deposit;                       // exactly parameter RingDeposit in force (0 allowed)
    std::uint64_t nonce{0};               // the discoverer's nonce sequence, shared with transfers
    Bytes public_key;                     // optional once the key is registered (D15)
    Bytes signature;
};

// RING_REVEAL (carried by a ring batch, B3.6). No signature: only the discoverer knows the salt.
// commit_index is the commit's position in the ring_commits list of block commit_height.
struct RingReveal {
    std::uint64_t version{kVersion1};
    std::uint64_t commit_height{0};
    std::uint64_t commit_index{0};
    Bytes salt;                           // kRingSaltBytes
    std::uint64_t certificate_type{1};    // 1 = quadratic (R4)
    std::uint64_t certificate_version{kVersion1};
    Bytes certificate;                    // encode(QuadCertificate) for type 1
    bool operator==(const RingReveal&) const = default;
};

// RING_PAYEE (main-block transaction): the current payee of a ring names the next one (R6).
struct RingPayee {
    std::uint64_t version{kVersion1};
    std::string network_id;
    std::uint64_t ring{0};                // ring number
    Address payee;                        // the new payee
    std::uint64_t nonce{0};               // the current payee's nonce sequence
    Bytes public_key;                     // of the current payee; optional once registered
    Bytes signature;                      // by the current payee
};

// M2 Notes, part 1 (monetary-layer.md, "Loans as promissory notes"; agreed 2026-12-06): promissory
// notes (veksels). One main-block transaction with three kinds:
//   Issue   - the signer (issuer) promises to pay the holder on a schedule: one payment (a discount
//             note) or a list of (height, amount) (a coupon bond, instalments). `holder` is the first
//             holder; with a price (`money`), the holder pays it to the issuer in the same transaction
//             and signs too (delivery versus payment).
//   Endorse - the signer (the current holder) passes the note to `holder`, with or without recourse;
//             with a price, the new holder pays it and signs too.
//   Pay     - the signer (anyone) pays `money` towards the note; the chain routes it to whoever holds
//             the note at that block, the oldest instalment first. Early and partial payment allowed.
// Amounts are micro-units of main-chain primes (any mix, as the wallet pays). The signer pays the fee
// and uses its nonce sequence (shared with transfers). A note's ID is noteId(its issue transaction).
// Claim (version 2): the holder of a note secured by a ring lien takes the ring after a default.
enum class NoteKind : std::uint8_t { Issue = 1, Endorse = 2, Pay = 3, Claim = 4, Bid = 5 };  // Bid: version 3

struct NotePayment {
    std::uint64_t height{0};  // due at the end of this main block
    Amount amount;
    bool operator==(const NotePayment&) const = default;
};

struct NoteMoney {
    Integer asset;  // a main-chain prime
    Amount amount;
    bool operator==(const NoteMoney&) const = default;
};

struct NoteTx {
    std::uint64_t version{kVersion1};
    std::string network_id;
    NoteKind kind{NoteKind::Issue};
    Address signer;                     // issuer (issue), current holder (endorse), payer (pay)
    Hash256 note{};                     // endorse, pay: the note's ID; zero for an issue
    std::vector<NotePayment> schedule;  // issue only: strictly increasing heights
    Address holder;                     // issue: the first holder; endorse: the new holder; pay: empty
    bool recourse{false};               // endorse only: the endorser answers if the issuer does not pay
    Amount paid;                        // endorse only: what the note has been paid so far, as both sides saw it;
                                        // refused if the note has changed (a payment cannot slip in before a sale)
    std::vector<NoteMoney> money;       // issue, endorse: the price (from the holder to the signer); pay: the payment
    Integer fee_asset;
    Amount fee;
    std::uint64_t nonce{0};             // the signer's
    Bytes public_key;                   // the signer's; optional once registered (D15)
    // Version 2 (ring mortgages, monetary-layer.md "Liens on rings"; 2026-12-12): an issue may pledge ring
    // `lien_ring` (the issuer must be its payee) until the note is paid; if a payment is still unpaid
    // `lien_grace` blocks after its height, the holder may claim the ring (kind Claim). Version 1 has neither.
    std::uint64_t lien_ring{0};
    std::uint64_t lien_grace{0};
    // Version 3 (account liens, monetary-layer.md "Account liens"; 2026-12-13): an issue may carry an account
    // lien. While a payment of the note is overdue the issuer's address is arrested: it can only pay its
    // overdue account-lien notes, and at the end of every block its balances go to their holders.
    bool account_lien{false};
    Bytes signature;
    Bytes holder_key;                   // issue, endorse with a price: the (new) holder's; optional once registered;
                                        // not in the signed payload (added at co-signing; bound by the address)
    Bytes holder_signature;             // over the same payload
    bool operator==(const NoteTx&) const = default;
};

Bytes noteSigningPayload(const NoteTx& tx);  // every field but holder_key and the two signatures (both sign it)
Bytes encode(const NoteTx& tx);
bool decode(const Bytes& data, NoteTx& out, const Limits& limits, std::string& error);
Hash256 noteId(const NoteTx& issue);         // sha3 over the issue's signing payload (unique by the issuer's nonce)
constexpr std::size_t kMaxNoteSchedule = 600;  // payments in one note (50 years of monthly coupons)
constexpr std::size_t kMaxNoteMoney = 256;     // assets in one payment or price (64 before 2026-12-27)

// M3 banks, part 1 (monetary-layer.md, "Onboarding a bank", "Deposits are notes"; agreed 2026-12-06). One
// main-block transaction with four kinds:
//   Found   - BANK_FOUND: founders (each with a declared share; the capital is paid in beforehand to the
//             operations addresses by ordinary transfers, and checked there at inclusion)
//             and role addresses (deposit, operations); every founder and role address signs. The signer
//             (the first founder) pays the fee and uses its nonce. Bank ID = bankId(this transaction).
//   Redeem  - a customer turns in `amount` of its deposits at `bank`, to be paid to `payee` in primes by
//             the bank within parameter 50 blocks.
//   Settle  - an operations address of the bank pays `redemption` (exactly its amount) to its payee.
//   Reserve - an operations address moves primes into the bank's reserve account (keyless).
//   Release - (part 2) an operations address takes primes out of the reserve account back to itself, while
//             the bank is not frozen and the reserve stays at or above parameter 62 of its deposits.
//   Rate    - (part 2) an operations address sets the yearly rate on its sight deposits (`rate`, basis
//             points): a rise applies at once, a cut after parameter 61 blocks (engine_banks.cpp).
//   Borrow  - (part 2) the discount window: an operations address pledges `notes` it holds and borrows
//             `amount` from the Fed fund; loan ID = fedLoanId(this transaction).
//   Repay   - (part 2) an operations address repays `loan` (exactly what is owed); the pledges end.
// Depositing is a transfer of main-chain primes to an active bank's deposit address (engine.cpp).
enum class BankKind : std::uint8_t { Found = 1, Redeem = 2, Settle = 3, Reserve = 4, Release = 5, Rate = 6, Borrow = 7, Repay = 8,
                                     FxTrade = 9, FxFill = 10, FxDispute = 11, Service = 12 };
enum class BankRole : std::uint8_t { Deposit = 1, Operations = 2 };

struct BankFounder {
    Address address;
    Amount share;  // declared capital; paid in beforehand to the operations addresses (bank drill 2026-12-15)
    bool operator==(const BankFounder&) const = default;
};

struct BankRoleAddress {
    BankRole role{BankRole::Deposit};
    Address address;
    bool operator==(const BankRoleAddress&) const = default;
};

struct BankSignature {  // a co-signer of a Found: its key (optional once registered) and signature
    Address address;
    Bytes key;
    Bytes signature;
    bool operator==(const BankSignature&) const = default;
};

struct BankTx {
    std::uint64_t version{kVersion1};
    std::string network_id;
    BankKind kind{BankKind::Found};
    Address signer;
    Hash256 bank{};                       // redeem, settle, reserve
    std::string name;                     // found: optional, at most 64 bytes; service: the endpoint, host:port (empty: none)
    std::vector<BankFounder> founders;    // found: the first is the signer
    std::vector<BankRoleAddress> roles;   // found: at least one of each role, distinct addresses
    Amount amount;                        // redeem
    Address payee;                        // redeem
    Hash256 redemption{};                 // settle
    std::vector<NoteMoney> money;         // settle: the payment; reserve, release: what moves in or out
    std::uint64_t rate{0};                // rate: yearly, in basis points (at most kMaxBankRate)
    std::vector<Hash256> notes;           // borrow: the notes pledged, distinct
    Hash256 loan{};                       // repay
    // The FX desk (monetary-layer.md, "FX details"; built 2026-12-07).
    std::uint64_t currency{0};            // fx trade, dispute: kFxBtc or kFxUsdtTron
    std::uint64_t side{0};                // fx trade: kFxCustomerBuys (primes locked) or kFxCustomerSells (the bank pays)
    Amount other_amount;                  // fx trade: the other leg, in the currency's smallest unit (satoshi, micro-USDT)
    Hash256 quote{};                      // fx trade, dispute: the hash of the bank's signed quote
    Hash256 other_tx{};                   // fx trade (customer sells), fill, dispute: the other chain's transaction ID
    Hash256 trade{};                      // fx fill, dispute: the locked trade (fill with no other_tx: a refund)
    Bytes evidence;                       // fx dispute: the signed quote and anything else, at most kMaxFxEvidence bytes;
                                          // service: the service key, an ML-DSA public key (empty with no endpoint)
    Integer fee_asset;
    Amount fee;
    std::uint64_t nonce{0};
    Bytes public_key;                     // the signer's; optional once registered
    Bytes signature;
    std::vector<BankSignature> cosigners; // found: every other founder and role address, in address order
    bool operator==(const BankTx&) const = default;
};

Bytes bankSigningPayload(const BankTx& tx);  // every field but the cosigners (all sign this)
Bytes encode(const BankTx& tx);
bool decode(const Bytes& data, BankTx& out, const Limits& limits, std::string& error);
Hash256 bankId(const BankTx& found);         // sha3 over the found's signing payload
Hash256 redemptionId(const BankTx& redeem);  // sha3 over the redeem's signing payload
Address reserveAddress(const Hash256& bank); // the keyless reserve account: "pcrs1_" + 40 hex
Hash256 fedLoanId(const BankTx& borrow);      // sha3 over the borrow's signing payload
Address fedLoanAddress(const Hash256& loan); // the keyless holder of a defaulted Fed loan's notes: "pcfl1_" + 40 hex
Address fedFundAddress();                     // the keyless Fed fund: "pcfd1_" + 40 hex
constexpr std::size_t kMaxPledgedNotes = 64;
Hash256 fxTradeId(const BankTx& trade);       // sha3 over the trade's signing payload

// PUZZLE (main-block transaction, puzzles part 1): a solver's commit, then its reveal.
//   Commit - signed by the solver: commitment = puzzleCommitment(network, puzzle, solver, salt, answer),
//            the puzzle's deposit in `deposit_asset` (a main-chain prime) plus the minimum fee.
//   Reveal - no signature (only the solver knows the salt): puzzle, solver, salt, answer. Valid at least
//            one block after its commit and while the puzzle is open.
enum class PuzzleKind : std::uint8_t { Commit = 1, Reveal = 2 };
struct PuzzleTx {
    std::uint64_t version{kVersion1};
    std::string network_id;
    PuzzleKind kind{PuzzleKind::Commit};
    Hash256 puzzle{};
    Address solver;
    Hash256 commitment{};                 // commit
    Integer deposit_asset;                // commit
    Amount deposit;                       // commit: exactly the puzzle's deposit
    std::uint64_t nonce{0};               // commit: the solver's nonce sequence, shared with transfers
    Bytes public_key;                     // commit: optional once registered
    Bytes signature;                      // commit
    Bytes salt;                           // reveal: kPuzzleSaltBytes
    Integer answer;                       // reveal: x with g^x = h mod p
    bool operator==(const PuzzleTx&) const = default;
};
Bytes puzzleSigningPayload(const PuzzleTx& tx);
Bytes encode(const PuzzleTx& tx);
bool decode(const Bytes& data, PuzzleTx& out, const Limits& limits, std::string& error);
Hash256 puzzleCommitment(const std::string& network_id, const Hash256& puzzle, const Address& solver, const Bytes& salt,
                         const Integer& answer);
Address puzzleVaultAddress(const Hash256& puzzle);  // the keyless vault holding a puzzle's prize: "pcpz1_" + 40 hex
// h for a discrete-log puzzle: from the hash of the block before the opening and the puzzle ID, in [2, p - 2].
Integer puzzleTarget(const Integer& p, const Hash256& previous_block, const Hash256& puzzle);
// CASH (main-block transaction, cash step 3).
//   Buy     - signed by an active bank's operations address: `leaves` new notes of one value or stamp kind,
//             paid with `money` (main-chain primes, exactly leaves x denomination together) into the
//             kind's vault, plus the fee. At most kMaxCashLeavesPerBlock leaves in a block.
//   Refresh - no signature, no account: the spend proof's 46 public values (mode 0) and the SHA3 hash of
//             the proof, which travels beside the block in its cash sidecar. Spends the value note and
//             the stamp (two nullifiers), adds the new note; the stamp's value goes to the Fed fund.
//   Redeem  - the same with mode 1: the value vault pays the payee (public values 32..39, see cashPayee)
//             the denomination, oldest primes first.
//   Seal    - signed by any address, which pays the fee: up to kMaxCashSealsPerTx sealed claims on notes of
//             closed kinds (cashClaimSeal). A seal says nothing about the note, and names its payee, so
//             anyone may send it for the holder.
//   Claim   - no signature, no account: opens one seal from an earlier block. It shows the note's secret, its
//             place in the kind's tree, the payee and the salt. The chain checks the note against the tree and
//             the recorded nullifiers; no proof is involved.
// Cash transactions are never included as refused (a spend has no account to charge).
enum class CashTxKind : std::uint8_t { Buy = 1, Refresh = 2, Redeem = 3, Seal = 4, Claim = 5 };
constexpr bool cashHasProof(CashTxKind k) { return k == CashTxKind::Refresh || k == CashTxKind::Redeem; }
constexpr bool cashSigned(CashTxKind k) { return k == CashTxKind::Buy || k == CashTxKind::Seal; }
using CashDigest = std::array<std::uint32_t, 8>;
struct CashTx {
    std::uint64_t version{kVersion1};
    std::string network_id;
    CashTxKind kind{CashTxKind::Buy};
    Address buyer;                                     // buy; seal: the sender
    std::uint32_t series{0}, denomination{0};          // buy, claim: the kind
    std::vector<CashDigest> leaves;                    // buy: the new notes' commitments
    std::vector<NoteMoney> money;                      // buy
    Integer fee_asset;                                 // buy, seal
    Amount fee;                                        // buy, seal
    std::uint64_t nonce{0};                            // buy, seal: the signer's
    Bytes public_key;                                  // buy, seal: optional once registered
    Bytes signature;                                   // buy, seal
    std::array<std::uint32_t, kCashPublicValues> public_values{};  // spends
    Hash256 proof_hash{};                              // spends: sha3 of the proof bytes
    std::vector<Hash256> seals;                        // seal
    std::array<std::uint32_t, 4> note_key{}, note_randomness{};  // claim: the note's secret
    std::uint64_t leaf{0};                             // claim: its place in the kind's tree
    Address payee;                                     // claim
    Hash256 salt{};                                    // claim
    bool operator==(const CashTx&) const = default;
};
Hash256 cashClaimSeal(const CashTx& claim);  // the seal a claim opens: over the network and all the claim's fields
Bytes cashSigningPayload(const CashTx& tx);
Bytes encode(const CashTx& tx);
bool decode(const Bytes& data, CashTx& out, const Limits& limits, std::string& error);
Hash256 cashTxId(const CashTx& tx);  // sha3 of the encoding
// A cash transaction as a wallet submits it: a spend with its proof (empty for a buy). The proof is
// not part of the transaction (it travels beside the block).
struct CashSubmission {
    CashTx tx;
    Bytes proof;
    bool operator==(const CashSubmission&) const = default;
};
Bytes encode(const CashSubmission& s);
bool decode(const Bytes& data, CashSubmission& out, const Limits& limits, std::string& error);
// The keyless vault of a kind: "pccv1_" + 40 hex.
Address cashVaultAddress(std::uint32_t series, std::uint32_t denomination);
// A redemption's payee: public values 32..39 are 20 bits each, the 20 address bytes first byte first;
// the address is a pchy2_ address. Empty if a value is 2^20 or more.
std::optional<Address> cashPayee(const std::array<std::uint32_t, kCashPublicValues>& public_values);
std::array<std::uint32_t, 8> cashPayeeValues(const Address& pchy2_address);  // for wallets; zeros if not pchy2_

// Kind 2: the point P, from hashes of the block and the puzzle (x tried in turn until x^3 + ax + b is a
// square; y = its root with the parity of a hash bit). The spec must have passed the opening checks.
void puzzlePoint(const PuzzleSpec& spec, const Hash256& previous_block, const Hash256& puzzle, Integer& x, Integer& y);

// A puzzle's state (engine_puzzles.cpp applies the rules; the query socket reports it).
struct PuzzleCommitRecord {
    std::uint64_t height{0};      // block of the commit
    std::uint64_t index{0};       // its position among the block's puzzle transactions
    Address solver;
    Hash256 commitment{};
    Integer deposit_asset;
    Amount deposit;
    bool revealed{false};         // a valid reveal was included
    bool operator==(const PuzzleCommitRecord&) const = default;
};
struct Puzzle {
    enum class Status : std::uint8_t { Opening = 1, Open = 2, Solved = 3, Closing = 4, Closed = 5 };
    PuzzleSpec spec;
    Status status{Status::Opening};
    Integer target;               // h, from the block before the opening (kind 2: the x of P)
    Integer target_y;             // kind 2: the y of P (encoded only for kind 2)
    std::uint64_t opened{0};      // height the vote took effect
    std::uint64_t first_valid{0}; // block of the first valid reveal (0 = none yet)
    std::uint64_t settled{0};     // block it was solved or closed
    Address winner;               // solved
    Integer answer;               // solved: the winning x
    std::vector<PuzzleCommitRecord> commits;  // open commits (cleared when settled)
    bool operator==(const Puzzle&) const = default;
};
using PuzzleTable = std::map<Hash256, Puzzle>;  // by puzzle ID (the ID of its opening proposal)

void encode(Writer& w, const Hash256& id, const Puzzle& z);  // one puzzle table entry (snapshots, the state root, queries)
bool decode(Reader& r, Hash256& id, Puzzle& z, const Limits& limits);

Address auctionEscrowAddress();               // the keyless account holding ring-auction bids: "pcau1_" + 40 hex
Address fxEscrowAddress();                    // the keyless account holding locked FX primes: "pcfx1_" + 40 hex
constexpr std::uint64_t kFxBtc = 1, kFxUsdtTron = 2;                 // the currencies (fixed until governance, T2)
constexpr std::uint64_t kFxCustomerBuys = 1, kFxCustomerSells = 2;  // the side, seen from the customer
constexpr std::size_t kMaxFxEvidence = 8192;
bool fxCurrencyKnown(std::uint64_t c);
std::uint64_t fxDecimals(std::uint64_t c);    // 8 for BTC, 6 for USDT
const char* fxCurrencyName(std::uint64_t c);  // "BTC", "USDT-TRON"

constexpr std::size_t kMaxBankFounders = 64, kMaxBankRoles = 64, kMaxBankName = 64;
constexpr std::size_t kMaxServiceKey = 4096;  // a bank's service key (an ML-DSA-65 public key is 1,952 bytes)
constexpr std::uint64_t kMaxBankRate = 10000;  // 100% a year

Hash256 certificateHash(std::uint64_t type, std::uint64_t version, const Bytes& certificate);
Hash256 ringCommitment(const std::string& network_id, const Address& discoverer, const Bytes& salt,
                       const Hash256& certificate_hash);

struct BlockHeader {                  // D9 (no previous prime)
    std::uint64_t version{kVersion1};
    std::string network_id;
    std::uint64_t height{0};
    Hash256 previous_hash{};
    Integer prime;
    Hash256 policy_digest{};
    Hash256 validator_epoch_digest{};
    Hash256 ranges_root{};            // commits to the accepted ranges and the prime submission
    Hash256 transactions_root{};
    Hash256 state_root{};
    Hash256 extension_root{};
    Hash256 privacy_root{};           // reserved
    Hash256 finance_root{};           // reserved (monetary layer)
};

// History labels (2026-12-26): why a balance changed, as the engine reports it beside sent/received/fee.
// Not chain data: the follower's index keeps it and query answers carry it. None: a plain transfer, a reward,
// or anything the kind already says. Bank transaction causes equal their BankKind, notes 30 + NoteKind,
// puzzle transactions 40 + PuzzleKind, cash transactions 50 + CashTxKind; the rest are the per-block steps.
enum class MoneyCause : std::uint8_t {
    None = 0,
    BankFound = 1, BankRedeem = 2, BankSettle = 3, BankReserve = 4, BankRelease = 5, BankRate = 6, BankBorrow = 7,
    BankRepay = 8, FxTrade = 9, FxFill = 10, FxDispute = 11, BankService = 12,
    BankDeposit = 19,        // a transfer to a bank's deposit address
    ReserveShare = 20,       // a deposit's reserve part, moved to the bank's reserve
    ReserveTopUp = 21,       // the reserve topped up from the operations addresses
    RedemptionOverdue = 22,  // an overdue redemption paid by the chain
    FedLoanDefault = 23,     // a late Fed loan collected
    FedLoanClosed = 24,      // a Fed loan paid in full: pledges and surplus returned
    FxPaid = 25,             // a filled FX trade's primes released to the bank
    FxRefund = 26,           // an FX trade not filled in time, back to the customer
    NoteIssue = 31, NoteEndorse = 32, NotePay = 33, NoteClaim = 34, NoteBid = 35,
    NoteAuction = 36,        // a ring auction settled
    AccountLien = 37,        // an account lien collected
    PuzzleCommit = 41, PuzzleReveal = 42,
    PuzzleFund = 45,         // the prize moved from the Fed fund into the puzzle's vault
    PuzzleClose = 46,        // a closed puzzle's prize back to the Fed fund
    PuzzleRefund = 47,       // a solver's deposit back
    PuzzlePrize = 48,        // the prize paid to the winner
    CashBuy = 51, CashRefresh = 52, CashRedeem = 53, CashSeal = 54, CashClaim = 55,
    CashStamp = 56,          // a redemption's stamp: its value to the Fed fund
    CashClaimPaid = 57,      // a claim on a closed kind paid
    CashRest = 58,           // what a closed kind's vault holds after the claims, to the Fed fund
    ValidatorPay = 59,       // a validator's pay for an epoch
    RingIncome = 60          // ring income past the founder's debt, back to the owner
};
const char* moneyCauseName(MoneyCause cause);  // "fx-trade", ...; "" for None
bool isMoneyCause(std::uint8_t value);

// Bank drill 2026-12-15, fix 1 (docs/bank-drill-2026-12-15.md): a transaction included as refused. Its
// form and signatures are good, its nonce is the next one, its state check fails: it pays its fee and uses
// its nonce, nothing else. The reason is not on chain (each follower has it from its own replay).
enum class RefusedSection : std::uint8_t { Transfers = 1, RingCommits = 2, Notes = 3, Banks = 4 };
struct RefusalMark {
    RefusedSection section{RefusedSection::Transfers};
    std::uint32_t position{0};  // in that list of the block
    bool operator==(const RefusalMark&) const = default;
    auto operator<=>(const RefusalMark&) const = default;
};
Bytes signersLeaf(const Bytes& signers);  // the transactions_root leaf of Block::signers (only when any)
Bytes encodeRefusals(const std::vector<RefusalMark>& refused);  // the transactions_root leaf (only when any)
bool decodeRefusals(const Bytes& data, std::vector<RefusalMark>& out, std::size_t max_count);  // non-empty, increasing

struct Block {
    std::uint64_t version{kVersion1};
    BlockHeader header;
    std::vector<AcceptedRange> ranges;
    std::vector<KeyRecord> new_keys;     // keys first registered in this block
    std::vector<Transfer> transfers;     // D6/D16: included with the closing prime, in order
    std::vector<GovernanceTx> governance;  // A3-2: votes and ready messages, after the transfers
    std::optional<AcceptedPrime> prime;  // absent only for the genesis seed blocks
    // B3.4. Order of application: transfers, ring commits, ring payees, governance, then the
    // ring step (expiry, openings). Reveals are in ring batches (B3.6), applied before the block.
    std::vector<RingCommit> ring_commits;
    std::vector<RingPayee> ring_payees;
    // M2: note transactions, applied after the ring payees. Encoded only when there are any, so blocks
    // without notes keep their encoding and hash.
    std::vector<NoteTx> notes;
    std::vector<BankTx> banks;  // M3: after the notes; encoded only when there are any
    std::vector<PuzzleTx> puzzles;  // puzzles part 1: after the banks; encoded only when there are any
    std::vector<CashTx> cash;       // cash step 3: after the puzzles; encoded only when there are any. The
                                    // spends' proofs are not part of the block (they travel beside it).
    std::vector<RefusalMark> refused;  // fix 1: in increasing order; encoded only when there are any
    // Validator pay (2026-12-28): who signed the block before, a bitmap over the validators in force for this
    // one (their order). The proof is the certificate beside the decided value (consensus::Value::tip).
    Bytes signers;
};

Bytes rangeSigningPayload(const RangeSubmission& range);
Bytes transferSigningPayload(const Transfer& transfer);
Bytes validatorBindingPayload(const std::string& network_id, const ValidatorRecord& record);
Bytes primeSigningPayload(const PrimeSubmission& prime);
Bytes encode(const RangeSubmission& range);
Bytes encode(const PrimeSubmission& prime);
Bytes encode(const AcceptedRange& range);
Bytes encode(const AcceptedPrime& prime);
Bytes encodeCurveItems(const std::vector<curvework::Item>& items);  // as inside a prime submission
Bytes encode(const KeyRecord& key);
Bytes encode(const Transfer& transfer);
Bytes encode(const ValidatorRecord& record);
Bytes encode(const GovernanceProposal& proposal);
Bytes encode(const GovernanceTx& tx);
Bytes encode(const BlockHeader& header);
Bytes encode(const Block& block);
Bytes ringCommitSigningPayload(const RingCommit& commit);
Bytes ringPayeeSigningPayload(const RingPayee& payee);
Bytes encode(const RingCommit& commit);
Bytes encode(const RingReveal& reveal);
Bytes encode(const RingPayee& payee);
bool decode(const Bytes& data, RingCommit& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, RingReveal& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, RingPayee& out, const Limits& limits, std::string& error);

bool decode(const Bytes& data, RangeSubmission& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, PrimeSubmission& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, AcceptedRange& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, AcceptedPrime& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, KeyRecord& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, Transfer& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, ValidatorRecord& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, GovernanceProposal& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, GovernanceTx& out, const Limits& limits, std::string& error);
bool decode(const Bytes& data, Block& out, const Limits& limits, std::string& error);

Hash256 proposalId(const GovernanceProposal& proposal);
Bytes governanceSigningPayload(const GovernanceTx& tx);  // kind + proposal id, domain-separated

Hash256 submissionHash(const RangeSubmission& range);   // covers the signature bytes
Hash256 submissionHash(const PrimeSubmission& prime);   // covers the signature bytes
Hash256 blockHash(const BlockHeader& header);

// Leaves of ranges_root: each accepted range, each new key, then the accepted prime (type-tagged).
std::vector<Bytes> rangesRootLeaves(const Block& block);

}  // namespace primechain::next
