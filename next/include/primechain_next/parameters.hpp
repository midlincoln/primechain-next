#pragma once
// D20 / B3.1: every number is a protocol parameter. One table, voted with notice, never retroactive.
// Values are unsigned integers; shares are basis points (10,000 = 100%); the ring weight exponent
// is a fraction num/den. Each parameter has hard bounds in code (placeholders until a model gives
// ranges); changing a bound is a protocol upgrade.
#include "primechain_next/codec.hpp"

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace primechain::next {

// Stable identifiers: never renumber, never reuse. Numbers in brackets refer to the table in
// docs/protocol-parameters.md.
enum class Param : std::uint32_t {
    MainReward = 1,             // [1] micro-units per prime (D8)
    FinderShareBp = 2,          // [2] prime finder's share; composites get the rest (D8)
    MaxRangeComposites = 3,     // [3] composites per range (D4)
    MaxIntegerBytes = 4,        // [4] main-chain integer size (D14)
    MinFee = 5,                 // [5] minimum fee per piece (D16, 2026-12-27)
    MaxOutputs = 6,             // [6] outputs per transfer (D16)
    EpochLength = 7,            // [10] fee pool payout to the Fed fund every N blocks (D17)
    GovernanceNotice = 8,       // [11] blocks between quorum and effect (A3-2)
    ProposerSkipAfter = 9,      // [12] missed proposer turns before a skip (A3-3)
    TimeoutBaseMs = 10,         // [13] round timeout base (D11)
    TimeoutCapMs = 11,          // [13] round timeout cap (D11)
    CheckpointInterval = 12,    // [14] permanent certificate every K blocks (A3-3)
    CertificateWindow = 13,     // [14] all certificates of the last W blocks (A3-3)
    RingPrimeValue = 14,        // [17] value of a new ring prime, e * v per prime (rule A4; was the A3 budget)
    RingWeightExpNum = 15,      // [18] weight 1/j^(num/den) of ring j
    RingWeightExpDen = 16,      // [18]
    RingBacklogShareBp = 17,    // [19] share paid for primes older than the ring
    RingUpstreamShareBp = 18,   // [21] owners of the primes below; ring miner gets the rest
    RingFounderShareBp = 19,    // [22] founder
    RingKeptDownBp = 20,        // [23] kept by holders at each level down
    RingGateOpen = 21,          // [24] new rings allowed (0 or 1)
    RingRevealWindow = 22,      // [26] blocks
    RingEligibilityExponent = 23,  // [28] abs(D) <= F^t
    CertificateBytes = 24,      // [29]
    CertificateIntegerBytes = 25,  // [30]
    SegmentPaidRows = 26,       // [31]
    SegmentInertRows = 27,      // [32]
    SegmentsPerSignature = 28,  // [33]
    MiningMessageBytes = 29,    // [34]
    RingBatchBytes = 30,        // [35]
    RingsPaused = 31,           // [36] all rings paused (0 or 1); per-ring pauses are ring state
    CashTotalLimit = 32,        // [37]
    CashKindLimit = 33,         // [38]
    RsaKeyBits = 34,            // [40]
    MembershipStockBp = 35,     // [43] share of a bank's capital
    MembershipPaidInBp = 36,    // [43] part of the subscription paid in
    RingsPerEpoch = 37,         // [25] kappa: rings opened per epoch, at most (B3.4; doc value to be set)
    RingDeposit = 38,           // [27] deposit with each RING_COMMIT, in micro-units of any main-chain prime (0 allowed)
    GeneratorBytes = 39,        // [65] bytes per coefficient of a recorded generator, at most (B3.5; a policy tool)
    OpenRingsMax = 40,          // [66] open rings plus unsettled commits, at most (B3.8; a policy tool)
    RingBatchCost = 41,         // [67] cost budget per ring batch, in units (about 1 us each here; a policy tool)
    RingCostSignature = 42,     // [68] units per RING_WORK attached to a batch (its signature check)
    RingCostRow = 43,           // [69] units per row recorded (checked, applied, written)
    RingCostGenerator = 44,     // [70] units per generator per started 16,384 byte^2 of its larger coefficient
    RingCostCertificate = 45,   // [71] units per started 64 bytes of a reveal's certificate
    MessageBytes = 46,          // [15] a public message (submission), at most, in bytes (A3.2 N1, wire format)
    PendingPerClient = 47,      // [15] pending submissions per miner or wallet, at most (A3.2; enforced from N3)
    ValidatorMessageBytes = 48, // [72] a proposal, decision or catch-up chunk, at most, in bytes (A3.2 N1)
    TransfersPerBlock = 49,     // [8] transfers in one block, at most; also bounds its governance txs, ring commits
                                //     and payees, each list on its own (A3.2 N2); the waiting part is N3
    RangesPerBlock = 50,        // [73] range decisions (accepted ranges) in one block, at most (A3.2 N2)
    // A3.2 N3, the public port (per client = per IPv4 address; docs/validator-program.md). They do not
    // change what is valid, but every validator should treat miners and wallets alike, so they are in
    // the table (D20) like [15].
    PublicMessagesPerSecond = 51,  // [74] frames per second per client (token bucket, 2 s of burst)
    PublicBytesPerSecond = 52,     // [75] bytes per second per client (read no faster: TCP backpressure)
    PublicConnections = 53,        // [76] public connections, at most, in total
    PublicConnectionsPerIp = 54,   // [77] public connections per client address, at most
    PublicViolations = 55,         // [78] violations before a client is closed and its address backed off
    PublicBackoffSeconds = 56,     // [79] seconds a backed-off address is refused
    MaxMemoBytes = 57,             // [80] memo bytes per transfer, at most; 0 turns memos off (T1-0, D16)
    // M3 banks, part 1 (monetary-layer.md, "Onboarding a bank", "Deposits are notes").
    BankMinCapital = 58,           // [83] the founders' declared shares together, at least, in micro-units (new banks only)
    BankWaiting = 59,              // [84] blocks a registered bank waits before it may take deposits
    RedeemDeadline = 60,           // [50] blocks a bank has to pay a redemption before the reserve pays and it is frozen
    // M3 banks, part 2.
    RateNotice = 61,               // [91] blocks between a bank announcing a cut of its deposit rate and the cut applying
    ReserveRatio = 62,             // [44] reserve a bank keeps, at least, in basis points of its sight deposits (rho)
    FedSubscription = 63,          // [43] Fed shares subscribed at founding, basis points of capital; half is paid in
    DiscountSpread = 64,           // [49] discount rate above the interbank average, basis points a year
    DiscountFloor = 65,            // [49] discount rate, at least, basis points a year
    HaircutBank = 66,              // [49] haircut on a pledged note another bank answers for, basis points
    HaircutOther = 67,             // [49] haircut on any other pledged note, basis points
    DiscountTerm = 68,             // [49] longest Fed loan, in blocks; pledged notes end within it too
    DiscountLimit = 69,            // [49] a bank's Fed loans together, at most, as a multiple of its paid-in Fed shares
    MinFedLoan = 70,               // [49] the smallest Fed loan, in micro-units (bounds the number of loans)
    // The FX desk (monetary-layer.md, "FX details"; built 2026-12-07).
    FxPositionLimit = 71,          // [85] a bank's net open currency position, at most, basis points of its capital
    FxDeadline = 72,               // [86] blocks a bank has to fill a customer's locked FX trade
    FxDisputeWindow = 73,          // [87] blocks after a fill in which the customer may dispute; then the primes go to the bank
    FxMinSample = 74,              // [88] smallest FX trade counted for the valuation price, in micro-units
    FxCapBtc = 75,                 // a bank's open BTC position before any priced BTC trade, at most, in satoshi
    FxCapUsdt = 76,                // a bank's open USDT position before any priced USDT trade, at most, in micro-USDT
    FedMinInterest = 77,           // blocks of interest a Fed loan costs, at least (or its term if shorter)
    // Cash step 3 (monetary-layer.md, "Cash step 3, the remaining details", item 7).
    CashRedeemWindow = 78,         // blocks in one window of the redemption speed limit
    CashRedeemShareBp = 79,        // redemptions per kind in one window, at most, basis points of its notes outstanding
    CashRedeemMin = 80,            // redemptions per kind in one window allowed whatever the share gives
    // The Fed tax (monetary-layer.md, "The Fed tax and infrastructure pay"; built 2026-12-27)
    FedTaxBp = 81,                 // [92] share of all new money paid to the Fed fund; 10% is a hard bound (rule 5)
    // Pieces (one asset moved from one address to another) per block, 2026-12-27: monetary-layer.md, "Payments
    // in pieces". Each is a record written and hashed by every validator, about 0.1 to 0.4 ms.
    PaymentPieces = 82,            // [97] moved by the chain for bank transactions, and as many again by its own steps
    TransactionPieces = 83,        // [98] listed by a block's transfers; half as many by each other kind of transaction
    // Validator pay (monetary-layer.md, "Pay, like a salary"; built 2026-12-28)
    ValidatorPay = 84,             // [94] per validator per epoch, from the Fed fund; all pay together at most half its income
    ValidatorWorkBp = 85,          // [95] share of the epoch's blocks a validator must have signed to be paid
    // Curve work (docs/curve-work.md; 2026-12-29): items on elliptic curves in each closing prime's submission
    CurveWorkBits = 86,            // [99] size of the height's field prime, in bits
    CurveWorkItems = 87,           // [100] items per closing prime; 0 turns curve work off
};

// A3.2 N2: room kept in a validator message ([72]) for a proposal's or decision's own fields around
// its value (instance, round, signature, the previous and tip certificates, the decision's certificate, the
// works flag). Builders stop, and validity refuses, a value whose encoding (works included) is above
// [72] minus this, so every valid value can be sent.
constexpr std::size_t kValueMessageOverhead = 96u << 10;

struct ParamSpec {
    Param id;
    const char* name;
    u128 min;
    u128 max;
    u128 start;  // default starting value; the genesis Policy may change it within the bounds
};

using ParameterValues = std::map<std::uint32_t, u128>;  // parameter id -> value

const std::vector<ParamSpec>& parameterSpecs();
const ParamSpec* findParam(std::uint32_t id);
ParameterValues defaultParameters();
// Empty if every value is known, within its bounds, and the combined rules hold
// (shares <= 100%, timeout cap >= base); otherwise the reason.
std::string checkParameters(const ParameterValues& values);
Hash256 parametersDigest(const ParameterValues& values);

// The table with its history: value(id, h) is the value in force for block h.
class ParameterTable {
public:
    ParameterTable() = default;
    explicit ParameterTable(const ParameterValues& genesis);

    u128 value(Param id, std::uint64_t height) const;
    ParameterValues valuesAt(std::uint64_t height) const;
    Hash256 digestAt(std::uint64_t height) const { return parametersDigest(valuesAt(height)); }
    // Record new values in force from `height` on (height must not be below the last change).
    void set(std::uint64_t height, const ParameterValues& changes);
    std::size_t changeCount() const;              // history entries after genesis
    Hash256 historyDigest() const;                // covers every entry (state root)
    void encode(Writer& w) const;
    bool decode(Reader& r, std::string& error);
    bool operator==(const ParameterTable& other) const { return history_ == other.history_; }

private:
    std::map<std::uint32_t, std::vector<std::pair<std::uint64_t, u128>>> history_;  // id -> (from height, value)
};

}  // namespace primechain::next
