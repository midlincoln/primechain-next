#include "primechain_next/engine.hpp"
#include "primechain_next/consensus_messages.hpp"
#include "primechain_next/pratt.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <stdexcept>

namespace primechain::next {
namespace {

bool verify(const Bytes& key, const Bytes& payload, const Bytes& signature) {
    return verifyWithKey(key, payload, signature);
}

std::string grouped(u128 v) {  // 1024 -> "1,024"
    std::string digits = Amount::fromRaw(v).str(), out;
    for (std::size_t i = 0; i < digits.size(); ++i) {
        if (i && (digits.size() - i) % 3 == 0) out += ',';
        out += digits[i];
    }
    return out;
}

}  // namespace

ParameterValues Policy::genesisParameters() const {
    ParameterValues v = defaultParameters();
    auto put = [&](Param id, u128 value) { v[static_cast<std::uint32_t>(id)] = value; };
    put(Param::MainReward, reward_micro_units);
    put(Param::MinFee, min_fee_micro_units);
    put(Param::MaxOutputs, max_outputs);
    put(Param::EpochLength, epoch_length);
    put(Param::GovernanceNotice, governance_notice);
    put(Param::ProposerSkipAfter, proposer_skip_after);
    for (const auto& [id, value] : parameters) v[id] = value;  // unknown ids are caught by checkParameters
    return v;
}

Hash256 Policy::digest() const {
    Writer w;
    w.text("primechain-next/policy");
    w.varint(kVersion1);
    w.text(network_id);
    w.varint(limits.max_integer_bytes);
    w.hash(parametersDigest(genesisParameters()));
    if (lien_min_grace != kLienMinGrace || auction_blocks != kAuctionBlocks) {  // test networks only (genesis file): absent, the digest is unchanged
        w.text("lending-timing");
        w.varint(lien_min_grace);
        w.varint(auction_blocks);
    }
    if (side_start != 0) {  // side chains only (genesis file): absent, the digest is unchanged
        w.text("side-start");
        w.varint(side_start);
    }
    return sha3(w.data());
}

Engine::Engine(Policy policy, Genesis genesis) : policy_(std::move(policy)), validators_(std::move(genesis.validators)) {
    if (policy_.snapshot_interval == 0) throw std::invalid_argument("snapshot interval must be positive");
    const ParameterValues start = policy_.genesisParameters();
    if (const std::string why = checkParameters(start); !why.empty())
        throw std::invalid_argument("genesis parameters: " + why);
    params_ = ParameterTable(start);
    // D18: each genesis validator binds its consensus key to its payout address; both sign.
    std::set<Hash256> consensus_keys;
    for (const auto& v : validators_) {
        const Bytes payload = validatorBindingPayload(policy_.network_id, v);
        if (v.version != kVersion1 || v.consensus_key.empty() || v.payout_address.empty() ||
            v.payout_address != addressOfKey(v.payout_key) ||
            !verify(v.consensus_key, payload, v.consensus_signature) || !verify(v.payout_key, payload, v.payout_signature) ||
            !consensus_keys.insert(sha3(v.consensus_key)).second)
            throw std::invalid_argument("invalid genesis validator binding");
    }
    std::sort(validators_.begin(), validators_.end(), [](const ValidatorRecord& a, const ValidatorRecord& b) {
        return a.payout_address != b.payout_address ? a.payout_address < b.payout_address
                                                    : sha3(a.consensus_key) < sha3(b.consensus_key);
    });
    genesis_digest_ = validatorEpochDigest();
    ledger_.setCommon(0, {fedFundAddress()});  // ring tax and the ring shares of 2 and 3: one purse (2026-12-27)
    // D7: genesis seeds the primes 2 (#1) and 3 (#2), with no rewards (nominal issue 0: no holders).
    // A side chain seeds the two largest primes below its start instead (side-chains.md).
    std::vector<unsigned long> seeds{2ul, 3ul};
    if (policy_.side_start != 0) {
        if (policy_.side_start < 6 || policy_.side_start > (1ull << 62)) throw std::invalid_argument("side_start out of range");
        seeds.clear();
        for (std::uint64_t n = policy_.side_start - 1; seeds.size() < 2; --n)
            if (pratt::isPrime64(n)) seeds.insert(seeds.begin(), static_cast<unsigned long>(n));
    }
    for (const unsigned long p : seeds) {
        chain_frontier_ = accepted_frontier_ = Integer(p);
        std::string error;
        if (!ledger_.addMainPrime(Integer(p), height_ + 1, Amount{}, error)) throw std::logic_error(error);
        sealBlock(Integer(p), std::nullopt);
    }
}

Amount Engine::balance(const Address& address, const Integer& asset) const {
    return ledger_.owned(AssetId::main(asset), address);
}

Amount Engine::feePoolBalance(const Integer& asset) const { return ledger_.pool(AssetId::main(asset)); }

RingTerms Engine::ringTermsAt(std::uint64_t height) const {
    RingTerms t;
    t.prime_value = parameterAt(Param::RingPrimeValue, height);
    t.upstream_bp = parameterAt(Param::RingUpstreamShareBp, height);
    t.founder_bp = parameterAt(Param::RingFounderShareBp, height);
    t.kept_bp = parameterAt(Param::RingKeptDownBp, height);
    t.backlog_bp = parameterAt(Param::RingBacklogShareBp, height);  // [19] A4 backlog (B3.5)
    t.tax_bp = parameterAt(Param::FedTaxBp, height);                // [92] kept by the ring for good, as its value is
    return t;
}

// ---- accounts (state store: Table::Accounts and the accounts tree)
namespace {
struct AccountRecord {
    std::uint64_t index{0};
    Bytes key;
    std::uint64_t nonce{0};
};
std::optional<AccountRecord> readAccount(const state::StateView& v, const Address& a) {
    const auto b = v.get(state::Table::Accounts, Bytes(a.begin(), a.end()));
    if (!b) return std::nullopt;
    Reader r(*b, 64);
    AccountRecord rec;
    if (!r.varint(rec.index) || !r.bytes(rec.key, 1 << 16) || !r.varint(rec.nonce)) throw std::runtime_error("state store: bad account");
    return rec;
}
void writeAccount(state::StateView& v, const Address& a, const AccountRecord& rec) {
    Writer w;
    w.varint(rec.index);
    w.bytes(rec.key);
    w.varint(rec.nonce);
    v.put(state::Table::Accounts, Bytes(a.begin(), a.end()), w.data());
    Writer leaf;  // the accounts tree leaf: address, sha3(public key), nonce
    leaf.text(a);
    leaf.hash(sha3(rec.key));
    leaf.varint(rec.nonce);
    state::treeSet(v, state::TreeId::Accounts, rec.index, merkleLeafHash(leaf.data()));
}
AccountRecord accountOrNew(const state::StateView& v, const Address& a) {
    if (auto rec = readAccount(v, a)) return *rec;
    AccountRecord rec;
    rec.index = state::treeSize(v, state::TreeId::Accounts);  // appended in order of first appearance
    return rec;
}
}  // namespace

std::uint64_t Engine::nonce(const Address& address) const {
    const auto rec = readAccount(ledger_.state(), address);
    return rec ? rec->nonce : 0;
}

bool Engine::hasKey(const Address& address) const { return keyOf(address).has_value(); }

std::optional<Bytes> Engine::keyOf(const Address& address) const {
    const auto rec = readAccount(ledger_.state(), address);
    if (!rec || rec->key.empty()) return std::nullopt;
    return rec->key;
}

Hash256 Engine::validatorEpochDigest() const {
    Writer w;
    w.text("primechain-next/validator-epoch");
    w.varint(validators_.size());
    for (const auto& v : validators_) w.bytes(encode(v));
    return sha3(w.data());
}

Hash256 Engine::stateRoot() const {
    Writer w;
    w.text("primechain-next/state/v3");  // the state store design (testnet 3)
    w.varint(height_);
    w.integer(chain_frontier_);
    w.integer(accepted_frontier_);
    w.hash(validatorEpochDigest());
    // State store design: four append-only Merkle trees (primes, balances, pools, accounts), each by (leaf count, root).
    for (const auto id : {state::TreeId::Primes, state::TreeId::Balances, state::TreeId::Pools, state::TreeId::Accounts}) {
        w.varint(state::treeSize(ledger_.state(), id));
        w.hash(state::treeRoot(ledger_.state(), id));
    }
    w.hash(governanceDigest());
    if (!notes_.empty() || !banks_.empty()) {  // M2/M3: notes and banks (absent: the root is unchanged)
        w.text("primechain-next/notes");
        w.hash(cachedFinanceRoot());
    }
    if (!puzzles_.empty()) {  // puzzles part 1 (absent: the root is unchanged)
        w.text("primechain-next/puzzles");
        w.hash(puzzlesRoot());
    }
    if (!cash_series_.empty()) {  // cash step 3 (absent: the root is unchanged)
        w.text("primechain-next/cash");
        w.hash(cashRoot());
    }
    return sha3(w.data());
}

Hash256 Engine::governanceDigest() const {
    Writer w;
    w.text("primechain-next/governance-state");
    w.hash(params_.historyDigest());
    w.varint(last_sequence_);
    w.varint(tallies_.size());
    for (const auto& [id, tally] : tallies_) {
        w.hash(id);
        w.varint(tally.voters.size());
        for (const auto& v : tally.voters) w.hash(v);
    }
    w.varint(ready_.size());
    for (const auto& [id, ready] : ready_) {
        w.hash(id);
        w.varint(ready.height);
        w.varint(ready.expiry);
        w.varint(ready.sequence);
    }
    w.varint(scheduled_.size());
    for (const auto& [height, proposal] : scheduled_) {
        w.varint(height);
        w.hash(proposalId(proposal));
    }
    w.varint(banned_.size());
    for (const auto& [key, height] : banned_) {
        w.hash(key);
        w.varint(height);
    }
    return sha3(w.data());
}

std::size_t Engine::votesFor(const Hash256& id) const {
    const auto it = tallies_.find(id);
    return it == tallies_.end() ? 0 : it->second.voters.size();
}

void Engine::noteChange(BalanceChange::Kind kind, const Address& address, const AssetId& asset, bool negative,
                        const Amount& amount, const Hash256& item, const Integer& start, const Integer& end, bool fresh_asset) {
    if (!policy_.report_changes || amount == Amount{}) return;
    const std::uint64_t h = height_ + 1;
    if (changes_height_ != h) {
        changes_.clear();
        changes_before_.clear();
        changes_height_ = h;
    }
    const std::pair<AssetId, Address> key{asset, address};
    if (changes_before_.find(key) == changes_before_.end())
        changes_before_.emplace(key, fresh_asset ? Amount{} : ledger_.owned(asset, address));
    BalanceChange c;
    c.kind = kind;
    c.cause = cause_;
    c.address = address;
    c.asset = asset;
    c.negative = negative;
    c.amount = amount;
    c.item = item;
    c.start = start;
    c.end = end;
    changes_.push_back(std::move(c));
}

std::vector<std::pair<GovernanceProposal, std::size_t>> Engine::proposalTallies() const {
    std::vector<std::pair<GovernanceProposal, std::size_t>> out;
    for (const auto& [id, t] : tallies_) out.emplace_back(t.proposal, t.voters.size());
    return out;
}

void Engine::setNonce(const Address& address, std::uint64_t n) {
    AccountRecord rec = accountOrNew(ledger_.state(), address);
    rec.nonce = n;
    writeAccount(ledger_.state(), address, rec);
}

bool Engine::checkSigned(const Bytes& payload, const Address& provider, const Bytes& key, const Bytes& signature,
                         std::string& error) const {
    const Bytes* use = &key;
    std::optional<Bytes> registered;
    if (key.empty()) {  // a registered key may be omitted
        registered = keyOf(provider);
        if (!registered) {
            error = "unknown sender: public key required on first use";
            return false;
        }
        use = &*registered;
    } else if (provider != addressOfKey(key)) {
        error = "address does not match public key";
        return false;
    }
    if (!verify(*use, payload, signature)) {
        error = "invalid signature";
        return false;
    }
    return true;
}

bool Engine::checkDivisors(const Integer& start, const Integer& end, const std::vector<Integer>& divisors,
                           std::string& error) const {
    if (end < start) { error = "range end before start"; return false; }
    const Integer length = end - start + 1;
    const u128 max_length = parameter(Param::MaxRangeComposites);
    if (length > Integer(static_cast<unsigned long>(max_length))) {
        error = "range is longer than " + grouped(max_length) + " composites";
        return false;
    }
    if (integerMagnitude(end).size() > parameter(Param::MaxIntegerBytes)) { error = "integer too large"; return false; }
    if (!length.fits_ulong_p() || divisors.size() != length.get_ui()) {
        error = "one divisor per integer is required";
        return false;
    }
    Integer n = start;
    for (const auto& d : divisors) {
        if (d <= 1 || d >= n || mpz_divisible_p(n.get_mpz_t(), d.get_mpz_t()) == 0) {
            error = "invalid divisor for " + n.get_str();
            return false;
        }
        ++n;
    }
    return true;
}

bool Engine::validateRange(const RangeSubmission& r, std::string& error) const {
    if (r.version != kVersion1) { error = "unsupported range version"; return false; }
    if (r.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (r.anchor != tip_) { error = "range is not anchored to the current tip"; return false; }
    if (r.start <= chain_frontier_) { error = "range starts at or below the chain frontier"; return false; }
    if (open_ranges_.size() >= parameter(Param::RangesPerBlock)) {  // A3.2 N2: only a prime can close it now
        error = "the open block holds the most ranges parameter 73 allows";
        return false;
    }
    if (r.start > accepted_frontier_ + 1 || r.end <= accepted_frontier_) {
        error = "range does not continue the accepted frontier";
        return false;
    }
    if (!checkDivisors(r.start, r.end, r.divisors, error)) return false;
    return checkSigned(rangeSigningPayload(r), r.provider, r.public_key, r.signature, error);
}

bool Engine::submitRange(const RangeSubmission& range, std::string& error) {
    if (!validateRange(range, error)) return false;
    pending_.push_back({arrivals_++, range, submissionHash(range)});
    return true;
}

std::optional<AcceptedRange> Engine::decideNextRange() {
    auto stale = [&](const Pending& p) { return p.range.end <= accepted_frontier_; };
    std::erase_if(pending_, stale);
    if (pending_.empty()) return std::nullopt;
    auto best = pending_.begin();
    for (auto it = pending_.begin(); it != pending_.end(); ++it)
        if (it->range.end > best->range.end || (it->range.end == best->range.end && it->arrival < best->arrival)) best = it;
    const Pending chosen = *best;
    pending_.erase(best);
    std::string ignored;
    if (!chosen.range.public_key.empty()) registerKey(chosen.range.provider, chosen.range.public_key, ignored);

    AcceptedRange accepted;
    accepted.provider = chosen.range.provider;
    accepted.accepted_start = accepted_frontier_ + 1;
    accepted.end = chosen.range.end;
    accepted.submission_hash = chosen.hash;
    const Integer offset = accepted.accepted_start - chosen.range.start;
    accepted.divisors.assign(chosen.range.divisors.begin() + static_cast<std::ptrdiff_t>(offset.get_ui()),
                             chosen.range.divisors.end());
    applyAccepted(accepted);
    drops_.ranges += std::erase_if(pending_, stale);
    return accepted;
}

void Engine::applyAccepted(const AcceptedRange& range) {
    // D2 revised (testnet 2): the divisors are evidence in the block only; prime certificates are
    // self-contained, so no divisor map is kept.
    accepted_frontier_ = range.end;
    open_ranges_.push_back(range);
}

// ---------------------------------------------------------------- transfers (D16)

// What a transaction costs every validator, in pieces. A transfer: its outputs, one prime to one receiver each
// (founder, 2026-12-27). Its inputs need no count: each is also in an output, but for one that pays the fee. The
// others: the assets they list, and two for the signer's own records.
std::size_t Engine::piecesOf(const Transfer& t) { return std::max<std::size_t>(1, t.outputs.size()); }
std::size_t Engine::piecesOf(const RingCommit&) { return 2; }
std::size_t Engine::piecesOf(const RingPayee&) { return 2; }
std::size_t Engine::piecesOf(const NoteTx& n) { return 2 + n.money.size(); }
std::size_t Engine::piecesOf(const BankTx& b) { return 2 + b.money.size(); }
std::size_t Engine::piecesOf(const PuzzleTx&) { return 2; }
std::size_t Engine::piecesOf(const CashTx& c) { return 2 + c.money.size(); }

std::size_t Engine::piecesPerBlock(bool transfers) const {
    const auto n = static_cast<std::size_t>(parameter(Param::TransactionPieces));
    return transfers ? n : n / 2;
}

bool Engine::checkTransferForm(const Transfer& t, std::string& error) const {
    if (t.version != kVersion1 && t.version != kTransferVersionRings) { error = "unsupported transfer version"; return false; }
    // B3.5: version 2 names assets (ring, q, i); version 1 only main-chain primes.
    const bool rings = t.version == kTransferVersionRings;
    auto idOf = [&](const Integer& q, std::uint64_t ring, std::uint32_t index) { return AssetId{ring, q, index}; };
    auto known = [&](const AssetId& x) { return x.isMain() ? x.i == 0 && ledger_.isMainPrime(x.q) : ledger_.exists(x); };
    if (!rings) {
        bool any = t.fee_ring != 0 || t.fee_index != 0;
        for (const auto& in : t.inputs) any = any || in.ring != 0 || in.index != 0;
        for (const auto& out : t.outputs) any = any || out.ring != 0 || out.index != 0;
        if (any) { error = "ring primes need transfer version 2"; return false; }
    }
    if (t.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (t.sender.empty()) { error = "missing sender"; return false; }
    if (t.nonce == 0) { error = "nonces start at 1"; return false; }
    if (t.inputs.empty() || t.outputs.empty()) { error = "transfer needs inputs and outputs"; return false; }
    if (t.outputs.size() > parameter(Param::MaxOutputs)) { error = "too many outputs"; return false; }
    // T1-0: the memo is checked for its length only, against [80] in force (0: memos are off).
    if (t.memo.size() > parameter(Param::MaxMemoBytes)) { error = "memo longer than parameter 80 allows"; return false; }
    if (t.fee < leastFee(t)) { error = "fee below minimum"; return false; }
    std::map<AssetId, Amount> spent;  // per asset: outputs + fee
    auto add = [&](const AssetId& asset, const Amount& amount) {
        const auto sum = spent[asset].add(amount);
        if (!sum) return false;
        spent[asset] = *sum;
        return true;
    };
    for (const auto& out : t.outputs) {
        const AssetId x = idOf(out.asset, out.ring, out.index);
        if (out.amount == Amount{} || out.receiver.empty()) { error = "empty output"; return false; }
        if (!known(x)) { error = "unknown asset " + x.str(); return false; }
        if (!add(x, out.amount)) { error = "amount overflow"; return false; }
    }
    const AssetId fee_x = idOf(t.fee_asset, t.fee_ring, t.fee_index);
    if (!known(fee_x)) { error = "unknown fee asset"; return false; }
    if (!add(fee_x, t.fee)) { error = "amount overflow"; return false; }
    for (std::size_t i = 0; i < t.inputs.size(); ++i) {
        const auto& in = t.inputs[i];
        const AssetId x = idOf(in.asset, in.ring, in.index);
        if (i > 0 && !(idOf(t.inputs[i - 1].asset, t.inputs[i - 1].ring, t.inputs[i - 1].index) < x)) {
            error = "inputs must be in strictly increasing asset order";
            return false;
        }
        if (in.amount == Amount{}) { error = "empty input"; return false; }
        if (!known(x)) { error = "unknown asset " + x.str(); return false; }
        const auto it = spent.find(x);
        if (it == spent.end() || it->second != in.amount) { error = "conservation violated for asset " + x.str(); return false; }
        spent.erase(it);
    }
    if (!spent.empty()) { error = "conservation violated: output or fee asset without input"; return false; }
    return checkSigned(transferSigningPayload(t), t.sender, t.public_key, t.signature, error);
}

bool Engine::submitTransfer(const Transfer& t, std::string& error) {
    // A3.2 N3: at most [8] transfers waiting (rule 6: "transfers per block and waiting"); checked first,
    // before the signature.
    if (!roomFor(pending_transfers_, kWaitTransfers, drops_.transfers, t, false, error)) return false;  // full, and it pays no more: before the signature
    if (!checkTransferForm(t, error)) return false;
    if (t.nonce <= nonce(t.sender)) { error = "nonce already used"; return false; }
    if (arrested(t.sender)) { error = arrestText(t.sender); return false; }
    for (const auto& in : t.inputs)  // memory audit 2026-12-17: only what the sender holds now waits
        if (ledger_.owned(AssetId{in.ring, in.asset, in.index}, t.sender) < in.amount) {
            error = "the sender does not hold the inputs (asset " + AssetId{in.ring, in.asset, in.index}.str() + ")";
            return false;
        }
    if (!admitWaiting(kWaitTransfers, t.sender, t.nonce, encode(t), error,
                      [&] { return roomFor(pending_transfers_, kWaitTransfers, drops_.transfers, t, true, error); })) return false;
    pending_transfers_.push_back(t);
    return true;
}

namespace {
std::string govKey(const Bytes& key) {  // a governance signer in waiting_by_ (not an address: "key:" and the raw hash)
    const Hash256 h = sha3(key);
    return "key:" + std::string(h.begin(), h.end());
}
}  // namespace

bool Engine::canPay(const Address& who, const Integer& asset, const Amount& amount) const {
    return !(ledger_.owned(AssetId::main(asset), who) < amount);
}

bool Engine::admitWaiting(WaitingList list, const std::string& who, std::optional<std::uint64_t> n, const Bytes& encoded,
                          std::string& error, const std::function<bool()>& room) {
    if (!room && waiting_bytes_[list] + encoded.size() > kMaxWaitingBytes) {
        error = "busy: the mempool holds the most bytes allowed for this kind (32 MB)";
        return false;
    }
    if (n && *n > nonce(who) + kMaxNonceAhead) {
        error = "nonce too far ahead: at most " + std::to_string(kMaxNonceAhead) + " past the chain's (" + std::to_string(nonce(who)) + ")";
        return false;
    }
    // Votes come only from active validators (checked before), who may vote many parameters in one block.
    if (const auto it = waiting_by_.find(who); list != kWaitGovernance && it != waiting_by_.end() && it->second >= kMaxWaitingPerSender) {
        error = "busy: " + std::to_string(kMaxWaitingPerSender) + " transactions of this sender are waiting already";
        return false;
    }
    const Hash256 h = sha3(encoded);
    if (waiting_since_.count(h)) { error = "already waiting"; return false; }
    if (room && !room()) return false;
    waiting_since_.emplace(h, height_);
    waiting_floor_ = {};
    ++waiting_by_[who];
    waiting_bytes_[list] += encoded.size();
    return true;
}

// After every block: items waiting longer than kMaxWaitingBlocks, or whose fee can no longer be paid, are
// dropped; then the counts, bytes and arrival heights are rebuilt from what is left.
void Engine::rebuildWaiting() {
    std::map<Hash256, std::uint64_t> since;
    std::map<std::string, std::size_t> by;
    std::array<std::size_t, kWaitLists> bytes{};
    auto sweep = [&](auto& list, WaitingList which, std::uint64_t& dropped, auto who, auto pays) {
        std::erase_if(list, [&](const auto& item) {
            const Bytes enc = encode(item);
            const Hash256 h = sha3(enc);
            const auto it = waiting_since_.find(h);
            const std::uint64_t at = it == waiting_since_.end() ? height_ : it->second;
            if (height_ > at + kMaxWaitingBlocks || !pays(item) || !since.emplace(h, at).second) {
                ++dropped;
                return true;
            }
            ++by[who(item)];
            bytes[which] += enc.size();
            return false;
        });
    };
    sweep(pending_transfers_, kWaitTransfers, drops_.transfers, [](const Transfer& t) { return t.sender; },
          [&](const Transfer& t) { return !(ledger_.owned(AssetId{t.fee_ring, t.fee_asset, t.fee_index}, t.sender) < t.fee); });
    sweep(pending_governance_, kWaitGovernance, drops_.governance, [](const GovernanceTx& g) { return govKey(g.signer_key); },
          [](const GovernanceTx&) { return true; });
    sweep(pending_ring_commits_, kWaitCommits, drops_.ring_commits, [](const RingCommit& c) { return c.discoverer; },
          [&](const RingCommit& c) { const auto cost = c.deposit.add(leastFee(c)); return cost && canPay(c.discoverer, c.deposit_asset, *cost); });
    sweep(pending_ring_payees_, kWaitPayees, drops_.ring_payees,
          [&](const RingPayee& p) { const RingEntry* r = registry_.ring(p.ring); return r ? r->payees.back().second : Address{}; },
          [](const RingPayee&) { return true; });
    sweep(pending_notes_, kWaitNotes, drops_.notes, [](const NoteTx& n) { return n.signer; },
          [&](const NoteTx& n) { return canPay(n.signer, n.fee_asset, n.fee); });
    sweep(pending_banks_, kWaitBanks, drops_.banks, [](const BankTx& b) { return b.signer; },
          [&](const BankTx& b) { return canPay(b.signer, b.fee_asset, b.fee); });
    sweep(pending_puzzles_, kWaitPuzzles, drops_.puzzles, [](const PuzzleTx& z) { return z.solver; },
          [&](const PuzzleTx& z) {
              if (z.kind != PuzzleKind::Commit) return true;
              const auto cost = z.deposit.add(leastFee(z));
              return cost && canPay(z.solver, z.deposit_asset, *cost);
          });
    sweep(pending_cash_, kWaitCash, drops_.cash,  // cash step 3: spends have no sender; they stay while they still apply
          [](const CashTx& c) { return cashSigned(c.kind) ? c.buyer : std::string(cashHasProof(c.kind) ? "(cash spends)" : "(cash claims)"); },
          [&](const CashTx& c) {
              std::string ignored;
              if (cashSigned(c.kind)) return c.nonce > nonce(c.buyer) && canPay(c.buyer, c.fee_asset, c.fee);
              return c.kind == CashTxKind::Claim ? checkCashClaim(c, nullptr, ignored) : checkCashSpendState(c, ignored);
          });
    waiting_since_ = std::move(since);
    waiting_by_ = std::move(by);
    waiting_bytes_ = bytes;
    waiting_floor_ = {};
}

bool Engine::applyTransfer(const Transfer& t, std::string& error) {
    if (t.nonce != nonce(t.sender) + 1) { error = "nonce out of order"; return false; }
    if (arrested(t.sender)) { error = arrestText(t.sender); return false; }
    for (const auto& in : t.inputs) {
        const AssetId x{in.ring, in.asset, in.index};
        if (ledger_.owned(x, t.sender) < in.amount) { error = "insufficient balance in asset " + x.str(); return false; }
    }
    if (!checkDeposits(t, error)) return false;  // M3: outputs to a bank's deposit address
    if (!t.public_key.empty() && !registerKey(t.sender, t.public_key, error)) return false;
    // The form check made the inputs exactly the outputs plus the fee, per asset.
    std::vector<std::pair<AssetId, Amount>> debits;
    for (const auto& in : t.inputs) debits.emplace_back(AssetId{in.ring, in.asset, in.index}, in.amount);
    std::vector<AssetLedger::Credit> credits;
    for (const auto& out : t.outputs) credits.push_back({AssetId{out.ring, out.asset, out.index}, out.receiver, out.amount});
    if (policy_.report_changes) {  // T1a: one sent and one received per output, then the fee
        const Hash256 item = sha3(encode(t));
        for (const auto& c : credits) {
            const auto role = bankRoleOf(banks_, c.receiver);  // history labels: a deposit at a bank
            const Cause cause(*this, role && role->second == BankRole::Deposit ? MoneyCause::BankDeposit : MoneyCause::None);
            noteChange(BalanceChange::Kind::Sent, t.sender, c.asset, true, c.amount, item);
            noteChange(BalanceChange::Kind::Received, c.receiver, c.asset, false, c.amount, item);
        }
        noteChange(BalanceChange::Kind::Fee, t.sender, AssetId{t.fee_ring, t.fee_asset, t.fee_index}, true, t.fee, item);
    }
    const SpendRefusal refused =
        ledger_.spend(t.sender, debits, credits, AssetId{t.fee_ring, t.fee_asset, t.fee_index}, t.fee, height_ + 1);
    if (refused != SpendRefusal::None)
        throw std::logic_error(std::string("ledger refused a checked transfer: ") + refusalText(refused));
    setNonce(t.sender, t.nonce);
    creditDeposits(t);
    return true;
}

bool Engine::chargeRefusal(const Address& who, std::uint64_t n, const Bytes& public_key, const AssetId& fee_asset,
                           const Amount& fee, const Hash256& item, std::string& error) {
    if (n != nonce(who) + 1) { error = "a refusal uses the next nonce"; return false; }
    if (arrested(who)) { error = arrestText(who); return false; }
    if (!ledger_.exists(fee_asset) || ledger_.owned(fee_asset, who) < fee) { error = "the fee holding cannot pay"; return false; }
    if (!public_key.empty() && !registerKey(who, public_key, error)) return false;  // checked by the form check
    if (policy_.report_changes) noteChange(BalanceChange::Kind::Fee, who, fee_asset, true, fee, item);
    std::vector<std::pair<AssetId, Amount>> debits;
    if (fee != Amount{}) debits.emplace_back(fee_asset, fee);
    const SpendRefusal r = ledger_.spend(who, debits, {}, fee_asset, fee, height_ + 1);
    if (r != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a checked refusal fee: ") + refusalText(r));
    setNonce(who, n);
    return true;
}

// ---------------------------------------------------------------- governance (A3-2)

bool Engine::checkGovernanceForm(const GovernanceTx& tx, std::string& error) const {
    const auto& p = tx.proposal;
    if (tx.version != kVersion1 || p.version != kVersion1) { error = "unsupported governance version"; return false; }
    if (p.network_id != policy_.network_id) { error = "governance: wrong network"; return false; }
    if (tx.kind == GovernanceTxKind::DoubleVote) return checkDoubleVote(tx, error);
    if (p.kind == GovernanceKind::ParamChange) {
        // D20: a non-empty list in increasing id order; known parameters; new values within the
        // hard bounds and different from the old ones. The old values are checked against the
        // table at inclusion and again at activation.
        if (p.changes.empty() || p.changes.size() > parameterSpecs().size()) { error = "governance: bad change list"; return false; }
        for (std::size_t i = 0; i < p.changes.size(); ++i) {
            const auto& c = p.changes[i];
            const ParamSpec* spec = findParam(c.id);
            if (!spec) { error = "governance: unknown parameter"; return false; }
            if (i > 0 && c.id <= p.changes[i - 1].id) { error = "governance: changes must be in increasing id order"; return false; }
            if (c.new_value < spec->min || c.new_value > spec->max) { error = std::string("governance: out of bounds: ") + spec->name; return false; }
            if (c.new_value == c.old_value) { error = "governance: change without effect"; return false; }
        }
    }
    if (!checkPauseProposal(p, error)) return false;
    if (!checkPuzzleProposal(p, error)) return false;
    if (!checkCashProposal(p, error)) return false;
    if (tx.kind == GovernanceTxKind::Ready) {
        if (p.kind != GovernanceKind::ValidatorAdd || tx.signer_key != p.validator.consensus_key) {
            error = "governance: ready must be signed by the validator being added";
            return false;
        }
    } else if (tx.kind != GovernanceTxKind::Vote) {
        error = "governance: unknown transaction kind";
        return false;
    }
    if (!verify(tx.signer_key, governanceSigningPayload(tx), tx.signature)) {
        error = "governance: invalid signature";
        return false;
    }
    return true;
}

// A proof stands on its own: both votes are for one step, name different values and verify with the same key.
bool Engine::checkDoubleVote(const GovernanceTx& tx, std::string& error) const {
    const DoubleVote& d = tx.proof;
    if (!tx.signature.empty() || (d.phase != 1 && d.phase != 2) || !(d.first < d.second)) {
        error = "governance: not a proof of a double vote";
        return false;
    }
    consensus::Vote v{{d.h, d.k}, d.round, static_cast<consensus::Phase>(d.phase), d.first, 0, {}};
    const bool one = verify(tx.signer_key, consensus::voteSigningPayload(policy_.network_id, d.set_digest, v), d.first_signature);
    v.value = d.second;
    if (!one || !verify(tx.signer_key, consensus::voteSigningPayload(policy_.network_id, d.set_digest, v), d.second_signature)) {
        error = "governance: the two votes are not both signed by this key";
        return false;
    }
    return true;
}

// The validator leaves the set with the next block (activateScheduled); what it has not been paid is lost. The
// block that holds the proof has made its payments before (puzzleStep), so pay due in that block is still paid.
void Engine::applyDoubleVote(const Hash256& key) {
    banned_.emplace(key, height_ + 1);
    banks_.payroll.signed_blocks.erase(key);
    for (const auto& v : validators_)
        if (sha3(v.consensus_key) == key) {
            const Hash256 id = validatorPayId(key, v.payout_address);
            std::erase_if(banks_.payouts, [&](const FedPayout& p) { return p.kind == FedPayoutKind::Pay && p.id == id; });
        }
    finance_root_cache_.reset();
}

bool Engine::submitGovernance(const GovernanceTx& tx, std::string& error) {
    if (pending_governance_.size() >= parameter(Param::TransfersPerBlock)) {  // A3.2 N3: [8] waiting
        error = "busy: the mempool holds the most governance transactions parameter 8 allows";
        return false;
    }
    if (!checkGovernanceForm(tx, error)) return false;
    if (tx.kind == GovernanceTxKind::DoubleVote) {  // one proof per validator waits; one is enough
        const Hash256 key = sha3(tx.signer_key);
        if (banned_.count(key) || std::none_of(validators_.begin(), validators_.end(), [&](const ValidatorRecord& v) { return v.consensus_key == tx.signer_key; })) {
            error = "governance: the key of this proof is not an active validator's";
            return false;
        }
        if (std::any_of(pending_governance_.begin(), pending_governance_.end(), [&](const GovernanceTx& g) {
                return g.kind == GovernanceTxKind::DoubleVote && g.signer_key == tx.signer_key;
            })) {
            error = "governance: a proof against this validator is waiting already";
            return false;
        }
    }
    if (tx.kind == GovernanceTxKind::Vote) {  // memory audit 2026-12-17: only active validators' votes wait
        const Hash256 voter = sha3(tx.signer_key);
        if (std::none_of(validators_.begin(), validators_.end(), [&](const ValidatorRecord& v) { return sha3(v.consensus_key) == voter; })) {
            error = "governance: voter is not an active validator";
            return false;
        }
    }
    if (!admitWaiting(kWaitGovernance, govKey(tx.signer_key), std::nullopt, encode(tx), error)) return false;
    pending_governance_.push_back(tx);
    return true;
}

// B3.6 (R2): a pause of one ring names a ring number; an emergency pause names one ring or all
// (0) and the hash of the fault report that shows the verifier faulty (nonzero; it is on chain in
// every vote). An emergency can only pause; unpausing always takes the notice.
bool Engine::checkPauseProposal(const GovernanceProposal& p, std::string& error) const {
    if (p.kind == GovernanceKind::RingPause && p.ring == 0) { error = "governance: a ring pause names a ring"; return false; }
    if (p.kind == GovernanceKind::EmergencyPause && p.evidence == Hash256{}) {
        error = "governance: an emergency pause needs the hash of its fault report";
        return false;
    }
    return true;
}

bool Engine::isScheduled(const Hash256& id) const {
    return std::any_of(scheduled_.begin(), scheduled_.end(), [&](const auto& e) { return proposalId(e.second) == id; });
}

// A ready message is useless once its proposal can no longer pass (expired at `height`, or its
// sequence is used up) and it is not waiting to take effect.
bool Engine::readyDead(const Hash256& id, std::uint64_t expiry, std::uint64_t sequence, std::uint64_t height) const {
    return (expiry < height || sequence <= last_sequence_) && !isScheduled(id);
}

// State checks at inclusion in the block being sealed (height_ + 1).
bool Engine::applyGovernance(const GovernanceTx& tx, std::string& error) {
    const std::uint64_t h = height_ + 1;
    if (tx.kind == GovernanceTxKind::DoubleVote) {
        const Hash256 key = sha3(tx.signer_key);
        if (banned_.count(key) || std::none_of(validators_.begin(), validators_.end(), [&](const ValidatorRecord& v) { return v.consensus_key == tx.signer_key; })) {
            error = "governance: the key of this proof is not an active validator's";
            return false;
        }
        applyDoubleVote(key);
        return true;
    }
    const Hash256 id = proposalId(tx.proposal);
    const auto& p = tx.proposal;
    if (p.kind == GovernanceKind::ValidatorAdd && banned_.count(sha3(p.validator.consensus_key))) {
        error = "governance: this validator key signed two votes for one step and never comes back";
        return false;
    }
    if (tx.kind == GovernanceTxKind::Ready) {
        if (ready_.count(id)) { error = "governance: ready already recorded"; return false; }
        if (readyDead(id, p.expiry_height, p.sequence, h)) { error = "governance: ready for a proposal that cannot pass"; return false; }
        ready_.emplace(id, Ready{h, p.expiry_height, p.sequence});
        return true;
    }
    if (p.validator_set_digest != validatorEpochDigest()) { error = "governance: vote for another validator set"; return false; }
    if (h > p.expiry_height) { error = "governance: proposal expired"; return false; }
    if (p.sequence <= last_sequence_) { error = "governance: sequence already used"; return false; }
    const Hash256 voter = sha3(tx.signer_key);
    const bool member = std::any_of(validators_.begin(), validators_.end(),
                                    [&](const ValidatorRecord& v) { return sha3(v.consensus_key) == voter; });
    if (!member) { error = "governance: voter is not an active validator"; return false; }
    if (p.kind == GovernanceKind::ParamChange) {  // stale or inconsistent with the table in force now
        ParameterValues next = params_.valuesAt(h);
        for (const auto& c : p.changes) {
            if (next.at(c.id) != c.old_value) { error = "governance: old value does not match the table"; return false; }
            next[c.id] = c.new_value;
        }
        if (const std::string why = checkParameters(next); !why.empty()) { error = "governance: " + why; return false; }
    }
    if ((p.kind == GovernanceKind::RingPause || p.kind == GovernanceKind::EmergencyPause) && p.ring != 0 &&
        !registry_.ring(p.ring)) {
        error = "governance: unknown ring";
        return false;
    }
    if (p.kind == GovernanceKind::PuzzleClose) {
        const auto it = puzzles_.find(p.puzzle_id);
        if (it == puzzles_.end() || (it->second.status != Puzzle::Status::Open && it->second.status != Puzzle::Status::Opening)) {
            error = "governance: no open puzzle with that ID";
            return false;
        }
    }
    if (p.kind == GovernanceKind::PuzzleOpen && puzzles_.count(id)) { error = "governance: puzzle already opened"; return false; }
    auto& tally = tallies_[id];
    tally.proposal = p;
    if (!tally.voters.insert(voter).second) { error = "governance: duplicate vote"; return false; }
    if (tally.voters.size() >= quorum(validators_.size())) {
        const std::uint64_t notice = static_cast<std::uint64_t>(params_.value(Param::GovernanceNotice, h));
        // R2: an emergency pause takes effect at once, from the next block (the batch of this block
        // was decided before its prime); every other change after the notice.
        // Cash step 3: a cash freeze too (an unfreeze takes the notice).
        const bool at_once = p.kind == GovernanceKind::EmergencyPause || (p.kind == GovernanceKind::CashFreeze && p.cash_freeze);
        const std::uint64_t effective = at_once ? h + 1 : std::max(p.effective_height, h + notice);
        scheduled_.emplace_back(effective, p);
        last_sequence_ = std::max(last_sequence_, p.sequence);
        tallies_.erase(id);
    }
    return true;
}

void Engine::activateScheduled(std::uint64_t height) {
    std::vector<std::pair<std::uint64_t, GovernanceProposal>> later;
    bool set_changed = false;
    for (auto& [effective, p] : scheduled_) {
        if (effective > height) { later.emplace_back(effective, std::move(p)); continue; }
        const Hash256 id = proposalId(p);
        if (p.kind == GovernanceKind::ParamChange) {
            // Applied only if every old value still holds (an earlier change may have moved it);
            // otherwise the whole change is dropped. Never retroactive: in force from `height` on.
            ParameterValues next = params_.valuesAt(height), changed;
            bool current = true;
            for (const auto& c : p.changes) {
                current &= next.at(c.id) == c.old_value;
                next[c.id] = changed[c.id] = c.new_value;
            }
            if (current && checkParameters(next).empty()) params_.set(height, changed);
        } else if (p.kind == GovernanceKind::ValidatorAdd) {
            // A3-3: a newcomer counts only if its signed "ready" was included before `height`.
            const auto ready = ready_.find(id);
            const auto& v = p.validator;
            const Bytes payload = validatorBindingPayload(policy_.network_id, v);
            const bool duplicate = std::any_of(validators_.begin(), validators_.end(),
                                               [&](const ValidatorRecord& x) { return x.consensus_key == v.consensus_key; });
            if (ready != ready_.end() && ready->second.height < height && !duplicate && !banned_.count(sha3(v.consensus_key)) && v.version == kVersion1 &&
                v.payout_address == addressOfKey(v.payout_key) &&
                verify(v.consensus_key, payload, v.consensus_signature) && verify(v.payout_key, payload, v.payout_signature)) {
                validators_.push_back(v);
                set_changed = true;
            }
        } else if (p.kind == GovernanceKind::RingPause) {  // B3.6 (R2), after the notice
            registry_.setPaused(p.ring, p.pause);
        } else if (p.kind == GovernanceKind::EmergencyPause) {  // B3.6 (R2), immediate
            if (p.ring != 0) registry_.setPaused(p.ring, true);
            else if (params_.value(Param::RingsPaused, height) == 0)
                params_.set(height, {{static_cast<std::uint32_t>(Param::RingsPaused), 1}});
        } else if (p.kind == GovernanceKind::PuzzleOpen) {  // puzzles part 1: h from the block just sealed
            const std::size_t live = static_cast<std::size_t>(std::count_if(puzzles_.begin(), puzzles_.end(), [](const auto& e) {
                return e.second.status == Puzzle::Status::Opening || e.second.status == Puzzle::Status::Open;
            }));
            if (live < kMaxOpenPuzzles && !puzzles_.count(id)) {
                Puzzle z;
                z.spec = p.puzzle;
                z.status = Puzzle::Status::Opening;  // funded from the Fed fund in the next block, or dropped
                drawPuzzleTarget(id, z);  // drawn again if the prize takes more than this block (payFedPromises)
                z.opened = height;
                puzzles_.emplace(id, std::move(z));
            }
        } else if (p.kind == GovernanceKind::PuzzleClose) {
            const auto it = puzzles_.find(p.puzzle_id);
            if (it != puzzles_.end() &&
                (it->second.status == Puzzle::Status::Open || it->second.status == Puzzle::Status::Opening))
                it->second.status = Puzzle::Status::Closing;
        } else if (p.kind == GovernanceKind::CashSeriesOpen || p.kind == GovernanceKind::CashFreeze ||
                   p.kind == GovernanceKind::CashClose) {  // cash step 3
            activateCashProposal(p, height);
        } else if (p.kind == GovernanceKind::ValidatorRemove && validators_.size() > 1) {
            const auto before = validators_.size();
            std::erase_if(validators_, [&](const ValidatorRecord& x) { return sha3(x.consensus_key) == p.remove_key_hash; });
            set_changed = validators_.size() != before;
        }
        ready_.erase(id);
    }
    scheduled_ = std::move(later);
    for (auto it = validators_.begin(); it != validators_.end() && !banned_.empty();) {  // double votes; never the last one
        if (validators_.size() > 1 && banned_.count(sha3(it->consensus_key))) {
            it = validators_.erase(it);
            set_changed = true;
        } else {
            ++it;
        }
    }
    if (set_changed) {
        std::sort(validators_.begin(), validators_.end(), [](const ValidatorRecord& a, const ValidatorRecord& b) {
            return a.payout_address != b.payout_address ? a.payout_address < b.payout_address
                                                        : sha3(a.consensus_key) < sha3(b.consensus_key);
        });
    }
}

// ---------------------------------------------------------------- closing prime, rewards, distribution

bool Engine::checkPrimeArithmetic(const Integer& p, const Integer& witness, const std::vector<Integer>& factors,
                                  const std::vector<PrattStep>& steps, std::string& error) const {
    if (integerMagnitude(p).size() > parameter(Param::MaxIntegerBytes)) { error = "prime too large"; return false; }
    if (accepted_frontier_ <= chain_frontier_) { error = "gap has no accepted composites"; return false; }
    if (p != accepted_frontier_ + 1) { error = "gap is not fully covered before the prime"; return false; }
    return checkPratt(p, witness, factors, steps, error);  // D2 revised: self-contained
}

bool Engine::checkCurveWork(const Address& provider, const std::vector<curvework::Item>& items, std::string& error) const {
    const u128 count = parameter(Param::CurveWorkItems);
    if (items.size() != count) {  // cheap, and covers "off": no items while [100] is 0
        error = "curve work: " + std::to_string(items.size()) + " items, the chain asks for " + std::to_string(static_cast<std::uint64_t>(count));
        return false;
    }
    if (count == 0) return true;
    CurveMemo& m = *curve_memo_;
    const u128 bits = parameter(Param::CurveWorkBits);
    if (m.tip != tip_ || m.bits != bits || m.q == 0) {  // a new height: derive its field once
        m.tip = tip_;
        m.bits = bits;
        m.q = curvework::fieldPrime(curvework::fieldSeed(policy_.network_id, tip_), static_cast<unsigned>(bits));
        m.results.clear();
    }
    Writer w;
    w.text("primechain-next/curve-work-check");
    w.text(provider);
    w.varint(static_cast<std::uint64_t>(count));
    w.bytes(encodeCurveItems(items));
    const Hash256 key = sha3(w.data());
    if (const auto it = m.results.find(key); it != m.results.end()) {
        error = it->second;
        return error.empty();
    }
    std::string why;
    const curvework::Params params{static_cast<unsigned>(bits), static_cast<std::uint32_t>(count)};
    const bool ok = curvework::checkBlock(curvework::curveSeed(policy_.network_id, tip_, provider), m.q, params, items, why);
    ++m.checks;
    if (m.results.size() >= 4096) m.results.clear();  // bounded; a flood only costs rechecks
    m.results[key] = ok ? std::string() : "curve work: " + why;
    error = m.results[key];
    return ok;
}

bool Engine::validatePrime(const PrimeSubmission& s, std::string& error) const {
    if (s.version != kVersion1) { error = "unsupported prime version"; return false; }
    if (s.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (s.anchor != tip_) { error = "prime is not anchored to the current tip"; return false; }
    if (!checkPrimeArithmetic(s.prime, s.witness, s.factors, s.steps, error)) return false;
    return checkSigned(primeSigningPayload(s), s.provider, s.public_key, s.signature, error);
}

bool Engine::registerKey(const Address& address, const Bytes& key, std::string& error) {
    if (address != addressOfKey(key)) {
        error = "key record address does not match its key";
        return false;
    }
    AccountRecord rec = accountOrNew(ledger_.state(), address);
    if (!rec.key.empty()) return true;  // already registered; nothing to add
    rec.key = key;
    writeAccount(ledger_.state(), address, rec);
    new_keys_.push_back({address, key});
    return true;
}

// D17, revised 2026-12-27 (one purse): at the end of an epoch the fee pool goes to the Fed fund.
// Validators are paid from the fund, a salary for work done (payValidators).
// At most [97] assets at a time: the rest stays in the pool for the next epoch.
void Engine::distributePools() {
    const std::vector<Address> payouts{fedFundAddress()};
    const auto most = static_cast<std::size_t>(parameter(Param::PaymentPieces));
    if (policy_.report_changes)  // T1a
        for (const auto& c : ledger_.poolPayouts(payouts, most))
            noteChange(BalanceChange::Kind::Distribution, c.receiver, c.asset, false, c.amount);
    if (banks_.payroll.blocks != 0)
        for (const auto& c : ledger_.poolPayouts(payouts, most))
            if (c.asset.isMain()) banks_.payroll.income = *banks_.payroll.income.add(c.amount);
    ledger_.distributePool(payouts, height_ + 1, most);
}

std::optional<Block> Engine::closeBlock(const PrimeSubmission& prime, std::string& error) {
    if (!validatePrime(prime, error)) return std::nullopt;
    // B3.6: reveals ride in ring batches. Without consensus, the queued reveals go into a batch of
    // their own if this block has none yet (the proposer would have put them into its batch).
    if (!pending_ring_reveals_.empty() && last_ring_batch_ < height_ + 1 && !ringsPausedAt(height_ + 1)) {
        RingBatchValue v;
        v.batch.network_id = policy_.network_id;
        v.batch.open_height = height_ + 1;
        v.batch.previous_main = tip_;
        const std::size_t limit = static_cast<std::size_t>(parameter(Param::RingBatchBytes));
        std::string ignored;
        const u128 budget = parameter(Param::RingBatchCost);  // B3.8: within the cost budget, or one reveal alone
        for (const auto& r : pending_ring_reveals_) {
            RingBatch trial = v.batch;
            trial.reveals.push_back(r);
            if (matchReveal(r, height_ + 1, ignored) && encode(trial).size() <= limit &&
                (trial.reveals.size() == 1 || ringBatchCost(trial, height_ + 1).cost <= budget))
                v.batch.reveals = std::move(trial.reveals);
        }
        if (!v.batch.reveals.empty() && !applyDecidedRingBatch(v, error)) return std::nullopt;
    }
    if (!prime.public_key.empty() && !registerKey(prime.provider, prime.public_key, error)) return std::nullopt;
    AcceptedPrime accepted;
    accepted.prime = prime.prime;
    accepted.witness = prime.witness;
    accepted.factors = prime.factors;
    accepted.steps = prime.steps;
    accepted.curve_items = prime.curve_items;
    accepted.provider = prime.provider;
    accepted.submission_hash = submissionHash(prime);  // covers the signature bytes
    PrimeContents candidates;
    candidates.transfers = byFee(pending_transfers_);
    pending_transfers_.clear();
    candidates.governance = std::move(pending_governance_);
    pending_governance_.clear();
    candidates.ring_commits = std::move(pending_ring_commits_);
    pending_ring_commits_.clear();
    candidates.ring_payees = std::move(pending_ring_payees_);
    pending_ring_payees_.clear();
    candidates.notes = byFee(pending_notes_);
    pending_notes_.clear();
    candidates.banks = byFee(pending_banks_);
    pending_banks_.clear();
    candidates.puzzles = std::move(pending_puzzles_);
    pending_puzzles_.clear();
    candidates.cash = std::move(pending_cash_);
    pending_cash_.clear();
    auto block = closeAccepted(accepted, candidates, /*strict=*/false, error);
    rebuildWaiting();
    std::erase_if(pending_ring_reveals_, [&](const RingReveal& v) {
        std::string ignored;
        return !matchReveal(v, height_ + 1, ignored);
    });
    return block;
}

std::optional<Block> Engine::closeAccepted(const AcceptedPrime& accepted, const PrimeContents& contents, bool strict,
                                           std::string& error) {
    if (accepted.version != kVersion1 || accepted.provider.empty()) { error = "invalid accepted prime"; return std::nullopt; }
    if (!checkPrimeArithmetic(accepted.prime, accepted.witness, accepted.factors, accepted.steps, error)) return std::nullopt;
    if (!checkCurveWork(accepted.provider, accepted.curve_items, error)) return std::nullopt;
    // A3.2 N2: at most [8] transfers in a block, and as many governance transactions, ring commits and
    // ring payees (each list on its own); and the block's contents must leave its prime value sendable
    // in a validator message ([72] minus kValueMessageOverhead). Strict (a proposed or replayed block):
    // refused. Live (the proposer): it stops adding items at either limit.
    const std::size_t max_items = static_cast<std::size_t>(parameter(Param::TransfersPerBlock));
    // Pieces (2026-12-27): each list has its allowance, and the chain's own payments have two. What does not
    // fit any more waits for the next block (live), or makes the block invalid (strict).
    tx_pieces_ = step_pieces_ = static_cast<std::size_t>(parameter(Param::PaymentPieces));
    waits_ = false;
    again_ = banks_.behind;
    if (again_) {
        banks_.behind = false;
        finance_root_cache_.reset();
    }
    // Validator pay: who signed the block before, one bit per validator in force, no other bit.
    if (!contents.signers.empty()) {
        const std::size_t n = validators_.size();
        if (contents.signers.size() != (n + 7) / 8 || (n % 8 != 0 && contents.signers.back() >> (n % 8) != 0)) {
            error = "the block's signers do not fit the validator set";
            return std::nullopt;
        }
        FedPayroll& roll = banks_.payroll;
        ++roll.blocks;
        for (std::size_t i = 0; i < n; ++i)
            if (contents.signers[i / 8] >> (i % 8) & 1) ++roll.signed_blocks[sha3(validators_[i].consensus_key)];
        finance_root_cache_.reset();
    }
    std::size_t listed = 0;  // by the current list, of what is included (what is left out uses up nothing)
    auto pieces = [&](const auto& t, std::size_t most) { return listed + piecesOf(t) <= most; };
    const char* const kTooManyPieces = "block lists more pieces than parameter 98 allows";
    const u128 value_limit = parameter(Param::ValidatorMessageBytes) - kValueMessageOverhead;
    // The prime submission (with its key and signature, at most 4,096 + 8,192 bytes), the header hash, varints.
    u128 value_bytes = encode(accepted).size() + 16384;
    auto fits = [&](const Bytes& encoded, std::size_t included) {
        return included < max_items && value_bytes + encoded.size() + 8 <= value_limit;
    };
    auto take = [&](const auto& t, std::size_t bytes) {  // included: its pieces and bytes are used
        listed += piecesOf(t);
        value_bytes += bytes + 8;
    };
    if (strict) {
        if (contents.transfers.size() > max_items || contents.governance.size() > max_items ||
            contents.ring_commits.size() > max_items || contents.ring_payees.size() > max_items ||
            contents.notes.size() > max_items || contents.banks.size() > max_items || contents.puzzles.size() > max_items ||
            contents.cash.size() > kMaxCashTxPerBlock) {
            error = "block holds more items than parameter 8 allows";
            return std::nullopt;
        }
        u128 total = value_bytes;
        for (const auto& t : contents.transfers) total += encode(t).size() + 8;
        for (const auto& g : contents.governance) total += encode(g).size() + 8;
        for (const auto& c : contents.ring_commits) total += encode(c).size() + 8;
        for (const auto& q : contents.ring_payees) total += encode(q).size() + 8;
        for (const auto& n : contents.notes) total += encode(n).size() + 8;
        for (const auto& b : contents.banks) total += encode(b).size() + 8;
        for (const auto& z : contents.puzzles) total += encode(z).size() + 8;
        for (const auto& c : contents.cash) total += encode(c).size() + 8;
        for (const auto& p : contents.cash_proofs) total += p.size() + 8;  // the sidecar rides in the same value
        if (total > value_limit) {
            error = "block contents exceed the validator message size (parameter 72)";
            return std::nullopt;
        }
    }
    // Bank drill fix 1: a transaction whose form is good but whose state check fails is included as refused
    // when it can pay its fee with the next nonce (the proposer may also leave it out). Replay: a marked one
    // must fail and pay; an unmarked one must apply. Returns 1: include, 0: leave out, -1: the block is invalid.
    last_refusals_.clear();
    included_refused_.clear();
    const std::set<RefusalMark> marked(contents.refused.begin(), contents.refused.end());
    if (strict) {
        for (const auto& x : contents.refused) {
            const std::size_t n = x.section == RefusedSection::Transfers     ? contents.transfers.size()
                                  : x.section == RefusedSection::RingCommits ? contents.ring_commits.size()
                                  : x.section == RefusedSection::Notes       ? contents.notes.size()
                                                                             : contents.banks.size();
            if (x.position >= n || marked.size() != contents.refused.size()) { error = "a refusal mark names no transaction"; return std::nullopt; }
        }
    }
    auto settle = [&](RefusedSection section, std::size_t i, std::size_t included, bool form, bool applied, const std::string& reason,
                      const Bytes& encoded, bool may_refuse, const auto& charge, const char* what) -> int {
        const bool mark = strict && marked.count(RefusalMark{section, static_cast<std::uint32_t>(i)});
        if (applied) {
            if (!mark) return 1;
            error = std::string("a ") + what + " marked refused applies";
            return -1;
        }
        std::string why;
        if (form && (strict ? mark : may_refuse) && charge(sha3(encoded), why)) {
            included_refused_.push_back(RefusalMark{section, static_cast<std::uint32_t>(strict ? i : included)});
            last_refusals_.emplace_back(sha3(encoded), reason);
            return 1;
        }
        if (!strict) return 0;
        error = mark ? std::string("a refused ") + what + " cannot pay: " + why : std::string("invalid ") + what + " in block: " + reason;
        return -1;
    };
    // 1. Transfers in order (D6, D16). Live: invalid ones are dropped or refused. Replay: as marked.
    included_transfers_.clear();
    for (std::size_t i = 0; i < contents.transfers.size(); ++i) {
        const auto& t = contents.transfers[i];
        std::string reason;
        if (!strict && t.nonce != nonce(t.sender) + 1) continue;  // not its turn
        if (!pieces(t, piecesPerBlock(true))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            continue;  // a smaller one may fit
        }
        const Bytes encoded = encode(t);
        if (!strict && !fits(encoded, included_transfers_.size())) break;
        const bool form = checkTransferForm(t, reason);
        const bool applied = form && applyTransfer(t, reason);
        const int r = settle(RefusedSection::Transfers, i, included_transfers_.size(), form, applied, reason, encoded, true,
                             [&](const Hash256& item, std::string& why) {
                                 return chargeRefusal(t.sender, t.nonce, t.public_key, AssetId{t.fee_ring, t.fee_asset, t.fee_index},
                                                      t.fee, item, why);
                             }, "transfer");
        if (r < 0) return std::nullopt;
        if (r > 0) {
            take(t, encoded.size());
            included_transfers_.push_back(t);
        }
    }
    // 1b. Ring commits, then payee changes (B3.4). A commit's index is its position in the block.
    included_ring_commits_.clear();
    listed = 0;
    for (std::size_t i = 0; i < contents.ring_commits.size(); ++i) {
        const auto& c = contents.ring_commits[i];
        std::string reason;
        if (!strict && c.nonce != nonce(c.discoverer) + 1) continue;  // not its turn
        if (!pieces(c, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            continue;  // a smaller one may fit
        }
        const Bytes encoded = encode(c);
        if (!strict && !fits(encoded, included_ring_commits_.size())) break;
        const bool form = checkRingCommitForm(c, reason);
        const bool applied = form && applyRingCommit(c, included_ring_commits_.size(), reason);
        const int r = settle(RefusedSection::RingCommits, i, included_ring_commits_.size(), form, applied, reason, encoded, true,
                             [&](const Hash256& item, std::string& why) {  // a commit's fee: the least one, in the deposit's asset
                                 return chargeRefusal(c.discoverer, c.nonce, c.public_key, AssetId::main(c.deposit_asset),
                                                      leastFee(c), item, why);
                             }, "ring commit");
        if (r < 0) return std::nullopt;
        if (r > 0) {
            take(c, encoded.size());
            included_ring_commits_.push_back(c);
        }
    }
    included_ring_payees_.clear();
    listed = 0;
    for (const auto& p : contents.ring_payees) {
        std::string reason;
        if (!pieces(p, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            break;
        }
        if (!strict && !fits(encode(p), included_ring_payees_.size())) break;
        if (checkRingPayeeForm(p, reason) && applyRingPayee(p, reason)) {
            take(p, encode(p).size());
            included_ring_payees_.push_back(p);
        } else if (strict) {
            error = "invalid ring payee change in block: " + reason;
            return std::nullopt;
        }
    }
    // 1b'. M2: note transactions (issue, endorse, pay), after the ring payees.
    included_notes_.clear();
    listed = 0;
    for (std::size_t i = 0; i < contents.notes.size(); ++i) {
        const auto& n = contents.notes[i];
        std::string reason;
        if (!strict && n.nonce != nonce(n.signer) + 1) continue;  // not its turn
        if (!pieces(n, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            continue;  // a smaller one may fit
        }
        const Bytes encoded = encode(n);
        if (!strict && !fits(encoded, included_notes_.size())) break;
        const bool form = checkNoteForm(n, reason);
        const bool applied = form && applyNote(n, reason);
        // The proposer does not refuse a note that a waiting issue or endorsement may still make valid.
        const bool may = !noteStateOpen(n, contents.notes);
        const int r = settle(RefusedSection::Notes, i, included_notes_.size(), form, applied, reason, encoded, may,
                             [&](const Hash256& item, std::string& why) {
                                 return chargeRefusal(n.signer, n.nonce, n.public_key, AssetId::main(n.fee_asset), n.fee, item, why);
                             }, "note transaction");
        if (r < 0) return std::nullopt;
        if (r > 0) {
            take(n, encoded.size());
            included_notes_.push_back(n);
        }
    }
    // 1b''. M3: bank transactions, after the notes; then redemptions past their deadline freeze their bank
    // and are paid from its reserve account.
    included_banks_.clear();
    reserve_moved_.clear();
    listed = 0;
    for (std::size_t i = 0; i < contents.banks.size(); ++i) {
        const auto& b = contents.banks[i];
        std::string reason;
        if (!strict && b.nonce != nonce(b.signer) + 1) continue;  // not its turn
        if (!pieces(b, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            continue;  // a smaller one may fit
        }
        const Bytes encoded = encode(b);
        if (!strict && !fits(encoded, included_banks_.size())) break;
        const bool form = checkBankForm(b, reason);
        const bool applied = form && applyBank(b, reason);
        if (waits_) {  // its payment needs more pieces than this block has left: never refused for that
            waits_ = false;
            if (strict) { error = "invalid bank transaction in block: " + reason; return std::nullopt; }
            continue;
        }
        const int r = settle(RefusedSection::Banks, i, included_banks_.size(), form, applied, reason, encoded, true,
                             [&](const Hash256& item, std::string& why) {
                                 return chargeRefusal(b.signer, b.nonce, b.public_key, AssetId::main(b.fee_asset), b.fee, item, why);
                             }, "bank transaction");
        if (r < 0) return std::nullopt;
        if (r > 0) {
            take(b, encoded.size());
            included_banks_.push_back(b);
        }
    }
    settleOverdueRedemptions();
    bankStep();
    fxStep();
    // 1b'''. Puzzles part 1: openings take their prize, then commits and reveals, then settlement.
    // An invalid puzzle transaction is left out (live) or makes the block invalid (strict); never refused.
    fundPuzzles();
    included_puzzles_.clear();
    listed = 0;
    for (const auto& z : contents.puzzles) {
        std::string reason;
        if (!strict && z.kind == PuzzleKind::Commit && z.nonce != nonce(z.solver) + 1) continue;  // not its turn
        if (!pieces(z, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            break;
        }
        if (!strict && !fits(encode(z), included_puzzles_.size())) break;
        if (checkPuzzleForm(z, reason) && applyPuzzle(z, included_puzzles_.size(), reason)) {
            take(z, encode(z).size());
            included_puzzles_.push_back(z);
        } else if (strict) {
            error = "invalid puzzle transaction in block: " + reason;
            return std::nullopt;
        }
    }
    puzzleStep();
    // 1b-cash. Cash step 3: buys, refreshes and redemptions, in the block's order; then each changed tree
    // records its root. Never refused: an invalid one is left out (live) or makes the block invalid (strict).
    // The spends' proofs come beside the block (contents.cash_proofs) or were submitted here.
    for (const auto& p : contents.cash_proofs) addCashProof(p);
    cashBegin();
    included_cash_.clear();
    listed = 0;
    for (const auto& c : contents.cash) {
        std::string reason;
        if (!pieces(c, piecesPerBlock(false))) {
            if (strict) { error = kTooManyPieces; return std::nullopt; }
            continue;
        }
        if (!strict) {
            if (included_cash_.size() >= kMaxCashTxPerBlock) break;
            const auto proof = cashHasProof(c.kind) ? cashProof(c.proof_hash) : std::optional<Bytes>(Bytes{});
            if (!proof) continue;  // never build a block around a spend whose proof is not here
            const std::size_t size = encode(c).size() + proof->size() + 16;
            if (value_bytes + size > value_limit) break;
            if (!checkCashForm(c, reason) || !applyCash(c, reason)) continue;
            take(c, size - 8);
            included_cash_.push_back(c);
        } else if (checkCashForm(c, reason) && applyCash(c, reason)) {
            listed += piecesOf(c);
            included_cash_.push_back(c);
        } else {
            error = "invalid cash transaction in block: " + reason;
            return std::nullopt;
        }
    }
    cashStep();
    // 1c. Governance votes and ready messages (A3-2), after the transfers.
    included_governance_.clear();
    for (const auto& g : contents.governance) {
        std::string reason;
        if (!strict && !fits(encode(g), included_governance_.size())) break;
        if (checkGovernanceForm(g, reason) && applyGovernance(g, reason)) {
            value_bytes += encode(g).size() + 8;
            included_governance_.push_back(g);
        } else if (strict) {
            error = "invalid governance transaction in block: " + reason;
            return std::nullopt;
        }
    }
    std::erase_if(tallies_, [&](const auto& entry) { return entry.second.proposal.expiry_height <= height_; });  // lapse
    // Ready messages of proposals that lapsed without passing are pruned with their tallies.
    std::erase_if(ready_, [&](const auto& e) { return readyDead(e.first, e.second.expiry, e.second.sequence, height_ + 1); });
    // 1d. The ring step (R5): commits past their window expire, then every ring whose earlier
    // commits are settled opens. The reveals of this block were applied with its ring batch (B3.6).
    ringStep(height_ + 1);
    expireCommits();
    openRings();
    // 2. The Fed tax ([92], rounded down), then the D8 rewards from the rest: half to the prime finder, half
    // per composite; remainders to the finder. The prime's total issue does not change.
    const Integer& p = accepted.prime;
    const std::uint64_t total = static_cast<std::uint64_t>(parameter(Param::MainReward));
    const std::uint64_t tax = static_cast<std::uint64_t>(u128(total) * parameter(Param::FedTaxBp) / 10000);
    const std::uint64_t mined = total - tax;
    const u128 composites_bp = 10000 - parameter(Param::FinderShareBp);
    const std::uint64_t composites_total = static_cast<std::uint64_t>(u128(mined) * composites_bp / 10000);
    const std::uint64_t finder = mined - composites_total;
    const std::uint64_t count = Integer(p - chain_frontier_ - 1).get_ui();
    const std::uint64_t share = composites_total / count;
    const AssetId asset = AssetId::main(p);
    if (tax != 0) {
        noteChange(BalanceChange::Kind::FedTax, fedFundAddress(), asset, false, Amount(tax));
        ledger_.credit(asset, fedFundAddress(), Amount(tax), height_ + 1);
        if (!contents.signers.empty()) banks_.payroll.income = *banks_.payroll.income.add(Amount(tax));  // the root cache is reset above
    }
    for (const auto& range : open_ranges_) {
        const auto amount = Amount(share).mul(Integer(range.end - range.accepted_start + 1).get_ui());
        if (!amount) throw std::overflow_error("reward overflow");
        noteChange(BalanceChange::Kind::RangeReward, range.provider, asset, false, *amount, Hash256{}, range.accepted_start, range.end);
        ledger_.credit(asset, range.provider, *amount, height_ + 1);
    }
    const Amount prime_reward(finder + composites_total % count);
    noteChange(BalanceChange::Kind::PrimeReward, accepted.provider, asset, false, prime_reward, Hash256{}, p, p);
    ledger_.credit(asset, accepted.provider, prime_reward, height_ + 1);
    if (!ledger_.addMainPrime(p, height_ + 1, Amount(total), error)) return std::nullopt;  // issued(p), for ring awards
    chain_frontier_ = p;
    pending_.clear();  // every queued batch was anchored to the previous tip
    pending_primes_.clear();
    // 3. D17: epoch distribution when the block being sealed ends an epoch.
    if ((height_ + 1) % parameter(Param::EpochLength) == 0) {
        distributePools();
        payValidators();
    }
    // 4. Ring auctions ending in this block close; then account liens: an arrested address's balances go to its
    // creditors, after every credit of the block.
    auctionStep();
    accountLienStep();
    return sealBlock(p, accepted, contents.signers);
}

Block Engine::sealBlock(const Integer& prime, const std::optional<AcceptedPrime>& accepted, const Bytes& signers) {
    Block block;
    block.ranges = std::move(open_ranges_);
    open_ranges_.clear();
    block.new_keys = std::move(new_keys_);
    new_keys_.clear();
    block.transfers = std::move(included_transfers_);
    included_transfers_.clear();
    block.governance = std::move(included_governance_);
    included_governance_.clear();
    block.ring_commits = std::move(included_ring_commits_);
    included_ring_commits_.clear();
    block.ring_payees = std::move(included_ring_payees_);
    included_ring_payees_.clear();
    block.notes = std::move(included_notes_);
    included_notes_.clear();
    block.banks = std::move(included_banks_);
    included_banks_.clear();
    block.puzzles = std::move(included_puzzles_);
    included_puzzles_.clear();
    block.cash = std::move(included_cash_);
    included_cash_.clear();
    block.refused = std::move(included_refused_);  // in section order, then position: increasing
    included_refused_.clear();
    block.signers = signers;
    block.prime = accepted;
    ++height_;
    accepted_frontier_ = prime;
    BlockHeader& h = block.header;
    h.network_id = policy_.network_id;
    h.height = height_;
    h.previous_hash = tip_;
    h.prime = prime;
    h.policy_digest = params_.digestAt(height_);  // D20: the table in force for this block
    h.validator_epoch_digest = validatorEpochDigest();
    h.ranges_root = merkleRoot(rangesRootLeaves(block));
    std::vector<Bytes> tx_leaves;
    for (const auto& t : block.transfers) tx_leaves.push_back(encode(t));
    for (const auto& g : block.governance) tx_leaves.push_back(encode(g));
    for (const auto& c : block.ring_commits) tx_leaves.push_back(encode(c));
    for (const auto& p : block.ring_payees) tx_leaves.push_back(encode(p));
    for (const auto& n : block.notes) tx_leaves.push_back(encode(n));
    for (const auto& b : block.banks) tx_leaves.push_back(encode(b));
    for (const auto& z : block.puzzles) tx_leaves.push_back(encode(z));
    for (const auto& c : block.cash) tx_leaves.push_back(encode(c));  // a spend's leaf commits to its proof's hash
    if (!block.refused.empty()) tx_leaves.push_back(encodeRefusals(block.refused));  // fix 1: the marks are committed
    if (!block.signers.empty()) tx_leaves.push_back(signersLeaf(block.signers));
    h.transactions_root = merkleRoot(tx_leaves);
    h.state_root = stateRoot();
    h.privacy_root = cashRoot();  // cash step 3: zero until a cash series is open
    h.finance_root = cachedFinanceRoot();  // M2/M3: zero while no note is open and no bank exists
    // ring-records section 3 (proposed form): the ring records with their tips and pause state,
    // ordered by number, the open commits, then the ring batch decided for this block (its ring
    // blocks and reveals), if any (B3.6: the root covers every ring batch since the last prime).
    h.extension_root = registry_.extensionRoot(open_batch_hash_);  // B3.8: cached leaf hashes
    open_batch_hash_ = {};
    tip_ = blockHash(h);
    if (!ledger_.journalActive()) pruneCashProofs(block);  // cash step 3 (not in dry runs)
    blocks_.push_back(block);
    activateScheduled(height_ + 1);  // A3-2/A3-3: changes effective at the next height start now
    if (store_) {  // D19: fail-stop if the block cannot be made durable
        std::string error;
        if (!store_->append(encode(block), error)) throw std::runtime_error("persistence failure: " + error);
    }
    // State store rule 3: the block is in the block file (synced) before the state commits it.
    commitState();
    if ((store_ || persistent_state_) && height_ % policy_.snapshot_interval == 0) {
        // B3.7: a persistent engine keeps in memory only the last blocks (the files hold all of them);
        // block s and the batch of open height s are kept, so blocks() and ringBatches() are never empty.
        std::erase_if(blocks_, [&](const Block& b) { return b.header.height < height_; });
        std::erase_if(ring_batches_, [&](const RingBatch& b) { return b.open_height < height_; });
    }
    return block;
}

bool Engine::verifyState(std::string& error, bool block_file) const {
    if (block_file && store_ && !store_->verifyBlocks(error)) return false;
    if (!ledger_.verifyState(error)) return false;
    state::TreeCheck accounts(ledger_.state(), state::TreeId::Accounts);
    bool ok = true;
    ledger_.state().scanPrefix(state::Table::Accounts, {}, [&](const Bytes& k, const Bytes&) {
        const Address a(k.begin(), k.end());
        const auto rec = readAccount(ledger_.state(), a);
        Writer leaf;
        leaf.text(a);
        leaf.hash(sha3(rec->key));
        leaf.varint(rec->nonce);
        return ok = accounts.add(rec->index, merkleLeafHash(leaf.data()), error);
    });
    if (!ok || !accounts.finish(error)) return false;
    if (!blocks_.empty() && blocks_.back().header.height == height_ && blocks_.back().header.state_root != stateRoot()) {
        error = "the state root does not match block " + std::to_string(height_);
        return false;
    }
    return true;
}

bool Engine::verifyTip(std::string& error) const {
    if (blocks_.empty() || blocks_.back().header.height != height_) {
        error = "the tip block is not loaded";
        return false;
    }
    if (blocks_.back().header.state_root != stateRoot()) {
        error = "the state root does not match block " + std::to_string(height_);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- replay and persistence (D19)

namespace {
const Bytes kLightKey{'l', 'i', 'g', 'h', 't'};
const Bytes kScrubKey{'s', 'c', 'r', 'u', 'b'};  // local: the scrub's position (not in the state root)

Bytes encodeScrub(const Engine::ScrubPosition& p) {
    Writer w;
    w.varint(p.phase);
    w.bytes(p.key);
    w.varint(p.level);
    w.varint(p.index);
    w.varint(p.passes);
    return w.data();
}

Engine::ScrubPosition decodeScrub(const Bytes& b) {  // a damaged position only restarts the pass
    Engine::ScrubPosition p;
    Reader r(b, 4096);
    std::uint64_t phase = 0, level = 0;
    if (r.varint(phase) && r.bytes(p.key, 1024) && r.varint(level) && r.varint(p.index) && r.varint(p.passes) && r.done() &&
        phase <= 11 && level < 64) {
        p.phase = static_cast<std::uint8_t>(phase);
        p.level = static_cast<std::uint8_t>(level);
        return p;
    }
    return {};
}
}  // namespace

bool Engine::scrubStep(std::uint64_t budget_ms, bool& pass_done, std::string& error) {
    using state::Table;
    using state::TreeId;
    pass_done = false;
    const auto start = std::chrono::steady_clock::now();
    auto elapsed = [&] {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
    };
    // Items between clock checks: few, so a slice on a cold disk stays near its budget (64 gave 725 ms
    // slices on the 1M-block data under a 300 MB cap).
    constexpr std::uint64_t kChunk = 4;
    const state::StateView v = ledger_.state().committed();
    constexpr Table kTables[6] = {Table::Primes, Table::Balances, Table::Holdings, Table::Pools, Table::PoolsOpen, Table::HoldingSizes};
    constexpr TreeId kTrees[4] = {TreeId::Primes, TreeId::Balances, TreeId::Pools, TreeId::Accounts};
    ScrubPosition& p = scrub_;
    try {
        do {
            bool done = false;
            if (p.phase < 6) {
                if (!AssetLedger::scrubTable(v, kTables[p.phase], p.key, kChunk, done, error)) return false;
            } else if (p.phase == 6) {  // accounts, as verifyState
                if (p.key.empty() && v.count(Table::Accounts) != state::treeSize(v, TreeId::Accounts)) {
                    error = "accounts: record count does not match the tree's leaf count";
                    return false;
                }
                bool ok = true;
                std::uint64_t n = 0;
                done = true;
                v.scan(Table::Accounts, p.key, {}, [&](const Bytes& k, const Bytes&) {
                    if (n == kChunk) return done = false;
                    ++n;
                    p.key = k;
                    p.key.push_back(0);
                    const Address a(k.begin(), k.end());
                    const auto rec = readAccount(v, a);
                    Writer leaf;
                    leaf.text(a);
                    leaf.hash(sha3(rec->key));
                    leaf.varint(rec->nonce);
                    return ok = state::checkLeaf(v, TreeId::Accounts, rec->index, merkleLeafHash(leaf.data()), error);
                });
                if (!ok) return false;
            } else if (p.phase < 11) {
                state::NodeCursor at{p.level, p.index};
                if (!state::checkTreeNodes(v, kTrees[p.phase - 7], at, kChunk, done, error)) return false;
                p.level = at.level;
                p.index = at.parent;
            } else {  // block frames
                if (store_ && !store_->verifyFrames(p.index, kChunk, done, error)) return false;
                if (!store_) done = true;
            }
            if (done) {
                const bool last = p.phase == 11;
                p = ScrubPosition{last ? std::uint8_t{0} : static_cast<std::uint8_t>(p.phase + 1), {}, 0, 0, p.passes + (last ? 1 : 0)};
                if (last) {
                    pass_done = true;
                    break;
                }
            }
        } while (elapsed() < budget_ms);
    } catch (const std::exception& ex) {  // a damaged record throws while it is read
        error = ex.what();
        return false;
    }
    if (persistent_state_ && ledger_.state().depth() == 1) ledger_.state().put(Table::Meta, kScrubKey, encodeScrub(p));
    return true;
}

void Engine::commitState() {
    state::StateView& v = ledger_.state();
    if (v.depth() != 1 || !v.owns()) {  // a dry run or a copy: nothing reaches the backend
        // A persistent engine must commit every block: a layer left pushed would silently stop all commits.
        if (persistent_state_) throw std::logic_error("state store: a block sealed with a dry-run layer still open");
        return;
    }
    if (persistent_state_) v.put(state::Table::Meta, kLightKey, encodeState());
    v.commit();  // LMDB: one synced transaction (crash point C3: all or nothing)
}

bool Engine::applyBlock(const Block& b, std::string& error) {
    const std::string where = " at height " + std::to_string(b.header.height);
    if (b.header.height != height_ + 1 || b.header.previous_hash != tip_) {
        error = "broken linkage" + where;
        return false;
    }
    if (b.ranges.size() > parameter(Param::RangesPerBlock)) {  // A3.2 N2
        error = "block holds more ranges than parameter 73 allows" + where;
        return false;
    }
    for (const auto& range : b.ranges) {
        if (range.version != kVersion1 || range.provider.empty() || range.accepted_start != accepted_frontier_ + 1 ||
            !checkDivisors(range.accepted_start, range.end, range.divisors, error)) {
            if (error.empty()) error = "invalid accepted range";
            error += where;
            return false;
        }
        applyAccepted(range);
    }
    for (const auto& key : b.new_keys) {
        if (hasKey(key.address) || !registerKey(key.address, key.public_key, error)) {
            if (error.empty()) error = "key registered twice";
            error += where;
            return false;
        }
    }
    if (!b.prime) {
        error = "missing prime" + where;
        return false;
    }
    PrimeContents contents;
    contents.transfers = b.transfers;
    contents.governance = b.governance;
    contents.ring_commits = b.ring_commits;
    contents.ring_payees = b.ring_payees;
    contents.notes = b.notes;
    contents.banks = b.banks;
    contents.refused = b.refused;
    contents.puzzles = b.puzzles;
    contents.cash = b.cash;
    contents.signers = b.signers;
    // Cash step 3: a replayed block is certified; its spends' proofs were checked when it was decided and
    // are pruned after 1,000 blocks (memory audit finding 3), so the replay does not need them.
    cash_trust_proofs_ = true;
    const auto rebuilt = closeAccepted(*b.prime, contents, /*strict=*/true, error);
    cash_trust_proofs_ = false;
    if (!rebuilt) {
        error += where;
        return false;
    }
    if (encode(*rebuilt) != encode(b)) {
        error = "block does not match its replay" + where;
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- catch-up by block files (A3.2 N4)

bool Engine::storedHeight(std::uint64_t h, Bytes& block, std::optional<Bytes>& ring_batch, std::string& error) const {
    if (!store_) { error = "no store"; return false; }
    if (h < 1 || h > height_ || h > store_->blockCount()) { error = "height " + std::to_string(h) + " is not stored"; return false; }
    if (!store_->read(h - 1, block, error)) return false;  // frame i holds height i + 1 (the two genesis seeds first)
    ring_batch.reset();
    if (const auto i = store_->rings().find(h)) {
        Bytes raw;
        if (!store_->rings().read(*i, raw, error)) return false;
        ring_batch = std::move(raw);
    }
    return true;
}

bool Engine::applyFetchedHeight(const std::optional<RingBatch>& batch, const Block& block, std::string& error, bool* conflict) {
    if (conflict) *conflict = false;
    const std::uint64_t h = height_ + 1;
    if (block.header.height != h) {
        error = "fetched block " + std::to_string(block.header.height) + " is not the next height " + std::to_string(h);
        return false;
    }
    if (block.header.previous_hash != tip_) {
        error = "fetched block " + std::to_string(h) + " does not follow the local tip";
        if (conflict) *conflict = true;
        return false;
    }
    const bool applied = last_ring_batch_ == h;  // the batch of the open block, from the rings file
    if (applied && (!batch || ring_batches_.empty() || encode(ring_batches_.back()) != encode(*batch))) {
        error = "the ring batch applied locally for height " + std::to_string(h) + " differs from the fetched one";
        if (conflict) *conflict = true;
        return false;
    }
    std::vector<Hash256> hashes;
    if (batch && !applied) {
        std::set<Hash256> seen;
        for (const auto& b : batch->blocks)
            for (const auto& g : b.groups)
                if (seen.insert(g.work_hash).second) hashes.push_back(g.work_hash);
    }
    auto step = [&](Engine& e) {
        if (batch && !applied && !e.applyCertifiedRingBatch(*batch, hashes, error)) {
            error = "ring batch for height " + std::to_string(h) + ": " + error;
            return false;
        }
        return e.applyBlock(block, error);
    };
    if (!dryRun(step)) return false;
    if (!step(*this)) throw std::logic_error("a fetched height that passed its dry run does not apply: " + error);
    return true;
}

std::optional<Engine> Engine::replay(const Policy& policy, const Genesis& genesis, const std::vector<Block>& blocks,
                                     std::string& error) {
    Engine e(policy, genesis);
    if (blocks.size() < 2 || encode(blocks[0]) != encode(e.blocks_[0]) || encode(blocks[1]) != encode(e.blocks_[1])) {
        error = "genesis mismatch";
        return std::nullopt;
    }
    for (std::size_t i = 2; i < blocks.size(); ++i)
        if (!e.applyBlock(blocks[i], error)) return std::nullopt;
    return e;
}

Bytes Engine::encodeState() const {
    Writer w;
    w.text("primechain-next/state-snapshot");
    w.varint(kSnapshotVersion);
    w.hash(policy_.digest());
    w.hash(genesis_digest_);
    w.varint(validators_.size());
    for (const auto& v : validators_) w.bytes(encode(v));
    w.varint(height_);
    w.integer(chain_frontier_);
    w.integer(accepted_frontier_);
    w.hash(tip_);
    ledger_.encode(w);  // the ledger's light part; primes, balances, pools and accounts are in the store
    // Governance state (A3-2) and the parameter table with its history (D20).
    params_.encode(w);
    w.varint(last_sequence_);
    w.varint(tallies_.size());
    for (const auto& [id, tally] : tallies_) {
        w.bytes(encode(tally.proposal));
        w.varint(tally.voters.size());
        for (const auto& v : tally.voters) w.hash(v);
    }
    w.varint(ready_.size());
    for (const auto& [id, ready] : ready_) {
        w.hash(id);
        w.varint(ready.height);
        w.varint(ready.expiry);
        w.varint(ready.sequence);
    }
    w.varint(scheduled_.size());
    for (const auto& [height, proposal] : scheduled_) {
        w.varint(height);
        w.bytes(encode(proposal));
    }
    w.varint(banned_.size());
    for (const auto& [key, height] : banned_) {
        w.hash(key);
        w.varint(height);
    }
    registry_.encode(w);  // ring records and open commits (B3.4)
    w.varint(last_ring_batch_);  // B3.5: one ring batch per main block
    // M2/M3: optional sections, a tag byte each, only when non-empty, in tag order (older snapshots stay readable).
    if (!notes_.empty()) {
        w.u8(1);
        w.varint(notes_.size());
        for (const auto& [id, n] : notes_) encode(w, id, n);
    }
    if (!banks_.empty()) {
        w.u8(2);
        encode(w, banks_);
    }
    if (!liens_.empty()) {  // ring mortgages
        w.u8(3);
        w.varint(liens_.size());
        for (const auto& [ring, l] : liens_) {
            w.varint(ring);
            w.hash(l.note);
            w.varint(l.grace);
            w.text(l.owner);
        }
    }
    if (!account_liens_.empty() || !diverted_.empty()) {  // account liens
        w.u8(4);
        w.varint(account_liens_.size());
        for (const auto& id : account_liens_) w.hash(id);
        w.varint(diverted_.size());
        for (const auto& [ring, d] : diverted_) {
            w.varint(ring);
            w.hash(d.note);
            w.text(d.owner);
        }
    }
    if (!auctions_.empty() || !auction_liens_.empty()) {  // ring mortgages, part 2
        w.u8(5);
        encodeAuctions(w);
    }
    if (!puzzles_.empty()) {  // puzzles part 1
        w.u8(6);
        encodePuzzles(w);
    }
    if (!cash_series_.empty()) {  // cash step 3
        w.u8(7);
        encodeCash(w);
    }
    return w.data();
}

bool Engine::decodeState(const Bytes& data, std::string& error) {
    Reader r(data, policy_.limits.max_integer_bytes);
    std::string tag;
    std::uint64_t version = 0, count = 0;
    Hash256 policy_digest{}, validator_digest{};
    const auto& l = policy_.limits;
    auto fail = [&](const std::string& message) {
        error = "snapshot: " + (r.error().empty() ? message : r.error());
        return false;
    };
    if (!r.text(tag, 64) || tag != "primechain-next/state-snapshot" || !r.varint(version) || version != kSnapshotVersion)
        return fail("bad header");
    if (!r.hash(policy_digest) || policy_digest != policy_.digest()) return fail("policy mismatch");
    if (!r.hash(validator_digest) || validator_digest != genesis_digest_) return fail("genesis validator mismatch");
    if (!r.varint(count) || count > l.max_list) return fail("bad validator set");
    std::vector<ValidatorRecord> validators(count);
    for (auto& v : validators) {
        Bytes raw;
        std::string inner;
        if (!r.bytes(raw, 2 * l.max_key_bytes + 2 * l.max_signature_bytes + l.max_text + 64) ||
            !decode(raw, v, l, inner))
            return fail("bad validator");
    }
    validators_ = std::move(validators);
    blocks_.clear();
    if (!r.varint(height_) || !r.integer(chain_frontier_) || !r.integer(accepted_frontier_) || !r.hash(tip_))
        return fail("bad frontier");
    std::string ledger_error;  // the ledger keeps its state view; only its light part is decoded
    if (!ledger_.decode(r, l.max_text, ledger_error)) return fail(ledger_error);
    tallies_.clear(); ready_.clear(); scheduled_.clear(); banned_.clear();
    auto readProposalBytes = [&](GovernanceProposal& out) {
        Bytes raw;
        std::string inner;
        return r.bytes(raw, 2 * l.max_key_bytes + 2 * l.max_signature_bytes + 1024) && decode(raw, out, l, inner);
    };
    std::string table_error;
    if (!params_.decode(r, table_error)) return fail(table_error);
    if (!r.varint(last_sequence_) || !r.varint(count)) return fail("bad governance state");
    for (std::uint64_t i = 0; i < count; ++i) {
        Tally tally;
        std::uint64_t voters = 0;
        if (!readProposalBytes(tally.proposal) || !r.varint(voters)) return fail("bad tally");
        for (std::uint64_t j = 0; j < voters; ++j) {
            Hash256 v{};
            if (!r.hash(v)) return fail("bad voter");
            tally.voters.insert(v);
        }
        tallies_.emplace(proposalId(tally.proposal), std::move(tally));
    }
    if (!r.varint(count)) return fail("bad ready set");
    for (std::uint64_t i = 0; i < count; ++i) {
        Hash256 id{};
        Ready ready;
        if (!r.hash(id) || !r.varint(ready.height) || !r.varint(ready.expiry) || !r.varint(ready.sequence)) return fail("bad ready entry");
        ready_.emplace(id, ready);
    }
    if (!r.varint(count)) return fail("bad schedule");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t height = 0;
        GovernanceProposal p;
        if (!r.varint(height) || !readProposalBytes(p)) return fail("bad scheduled change");
        scheduled_.emplace_back(height, std::move(p));
    }
    if (!r.varint(count)) return fail("bad banned keys");
    for (std::uint64_t i = 0; i < count; ++i) {
        Hash256 key{};
        std::uint64_t height = 0;
        if (!r.hash(key) || !r.varint(height) || !banned_.emplace(key, height).second) return fail("bad banned key");
    }
    std::string registry_error;
    if (!registry_.decode(r, l.max_text, registry_error)) return fail(registry_error);
    if (!r.varint(last_ring_batch_) || last_ring_batch_ > height_ + 1) return fail("bad ring batch height");
    ring_batches_.clear();
    pending_works_.clear();
    notes_.clear();
    banks_ = BankTable{};
    liens_.clear();
    account_liens_.clear();
    diverted_.clear();
    auctions_.clear();
    auction_liens_.clear();
    puzzles_.clear();
    cash_series_.clear();
    cash_kinds_.clear();
    cash_seals_ = 0;
    cash_seals_chain_ = {};
    finance_root_cache_.reset();
    for (std::uint8_t last = 0; !r.done();) {  // M2/M3: optional sections in tag order
        std::uint8_t tag = 0;
        if (!r.u8(tag) || tag <= last) return fail("bad state section");
        last = tag;
        if (tag == 1) {
            if (!r.varint(count) || count == 0 || count > r.remaining()) return fail("bad note table");
            for (std::uint64_t i = 0; i < count; ++i) {
                Hash256 id{};
                Note n;
                if (!decode(r, id, n, l.max_text) || !notes_.emplace(id, std::move(n)).second) return fail("bad note");
            }
        } else if (tag == 2) {
            if (!decode(r, banks_, l.max_text) || banks_.empty()) return fail("bad bank table");
        } else if (tag == 3) {
            if (!r.varint(count) || count == 0 || count > r.remaining()) return fail("bad lien table");
            for (std::uint64_t i = 0; i < count; ++i) {
                std::uint64_t ring = 0;
                RingLien x;
                if (!r.varint(ring) || !r.hash(x.note) || !r.varint(x.grace) || !r.text(x.owner, l.max_text) || !notes_.count(x.note) || !liens_.emplace(ring, x).second)
                    return fail("bad lien");
            }
        } else if (tag == 4) {
            std::uint64_t rings = 0;
            if (!r.varint(count) || count > r.remaining()) return fail("bad account liens");
            for (std::uint64_t i = 0; i < count; ++i) {
                Hash256 id{};
                if (!r.hash(id) || !notes_.count(id) || !account_liens_.insert(id).second) return fail("bad account lien");
            }
            if (!r.varint(rings) || rings > r.remaining() || (count == 0 && rings == 0)) return fail("bad ring diversions");
            for (std::uint64_t i = 0; i < rings; ++i) {
                std::uint64_t ring = 0;
                RingDiversion d;
                if (!r.varint(ring) || !r.hash(d.note) || !r.text(d.owner, l.max_text) || !diverted_.emplace(ring, d).second)
                    return fail("bad ring diversion");
            }
        } else if (tag == 5) {
            std::uint64_t pledged = 0;
            if (!r.varint(pledged) || pledged > r.remaining()) return fail("bad part 2 liens");
            for (std::uint64_t i = 0; i < pledged; ++i) {
                std::uint64_t ring = 0;
                if (!r.varint(ring) || !liens_.count(ring) || !auction_liens_.insert(ring).second) return fail("bad part 2 lien");
            }
            if (!r.varint(count) || count > r.remaining() || (count == 0 && pledged == 0)) return fail("bad auctions");
            for (std::uint64_t i = 0; i < count; ++i) {
                std::uint64_t ring = 0, cash = 0;
                RingAuction x;
                if (!r.varint(ring) || !r.hash(x.note) || !r.text(x.lender, l.max_text) || !r.text(x.owner, l.max_text) ||
                    !r.amount(x.debt) || !r.varint(x.end) || !r.text(x.best, l.max_text) || !r.amount(x.best_amount) ||
                    !r.varint(cash) || cash > kMaxNoteMoney || cash > r.remaining())
                    return fail("bad auction");
                for (std::uint64_t j = 0; j < cash; ++j) {
                    NoteMoney m;
                    if (!r.integer(m.asset) || !r.amount(m.amount)) return fail("bad auction bid");
                    x.cash.push_back(std::move(m));
                }
                if (!notes_.count(x.note) || !liens_.count(ring) || !auctions_.emplace(ring, std::move(x)).second) return fail("bad auction");
            }
        } else if (tag == 6) {
            std::string inner;
            if (!decodePuzzles(r, inner) || puzzles_.empty()) return fail("bad puzzle table: " + inner);
        } else if (tag == 7) {
            std::string inner;
            if (!decodeCash(r, inner)) return fail("bad cash state: " + inner);
        } else {
            return fail("unknown state section");
        }
    }
    if (!r.done()) return fail("trailing bytes");
    for (const auto& p : banks_.payouts)
        if (p.kind == FedPayoutKind::Prize && !puzzles_.count(p.id)) return fail("a promised prize without its puzzle");
    return true;
}

std::optional<Engine> Engine::open(const std::string& directory, const Policy& policy, const Genesis& genesis,
                                   std::string& error, const ReplayObserver& replayed) {
    auto store = std::make_shared<Store>();
    if (!store->open(directory, error)) return std::nullopt;
    // The state store (docs/state-store-design.md): the view at the last committed block.
    auto backend = state::openLmdb(directory + "/state", policy.state_map_bytes, error);
    if (!backend) return std::nullopt;
    state::StateView view(backend);
    const auto light = view.get(state::Table::Meta, kLightKey);
    Engine e(policy, genesis);  // genesis in memory; its state is copied into an empty store below
    auto readBlock = [&](std::uint64_t index, Block& out) {
        Bytes raw;
        std::string inner;
        if (!store->read(index, raw, error)) return false;
        if (!decode(raw, out, policy.limits, inner)) {
            error = "block file corrupt at frame " + std::to_string(index) + ": " + inner;
            return false;
        }
        return true;
    };
    // An empty store starts from genesis: the genesis state, copied table by table, then committed with
    // its light state (after the genesis blocks are in the block file: rule 3).
    auto seedStore = [&]() {
        bool empty = true;
        for (std::size_t t = 0; t < state::kTables && empty; ++t)
            view.scanPrefix(static_cast<state::Table>(t), {}, [&](const Bytes&, const Bytes&) { return empty = false; });
        if (!empty) {
            error = "state store holds data but no committed state";
            return false;
        }
        for (std::size_t t = 0; t < state::kTables; ++t)
            e.ledger_.state().scanPrefix(static_cast<state::Table>(t), {}, [&](const Bytes& k, const Bytes& v) {
                view.put(static_cast<state::Table>(t), k, v);
                return true;
            });
        e.ledger_.useState(std::move(view));
        e.persistent_state_ = true;
        e.commitState();
        return true;
    };
    e.ledger_.attachRowIndex(store->rowIndex());  // B3.5: rows live in the store's row index
    e.persist_rows_ = true;
    const RingFile& rings = store->rings();
    if (store->blockCount() == 0) {  // new chain: persist the genesis seed blocks, then the state
        if (rings.count() != 0) {
            error = "rings file without a block file";
            return std::nullopt;
        }
        if (light) {  // C6
            error = "the state store is ahead of the block file (no blocks); restore the block file or delete " +
                    directory + "/state to rebuild it";
            return std::nullopt;
        }
        for (const auto& b : e.blocks_)
            if (!store->append(encode(b), error)) return std::nullopt;
        if (!seedStore()) return std::nullopt;
        e.store_ = store;
        return e;
    }
    for (std::uint64_t i = 0; i < 2; ++i) {  // the block file starts with this genesis
        Block b;
        if (!readBlock(i, b)) return std::nullopt;
        if (encode(b) != encode(e.blocks_[i])) {
            error = "genesis mismatch in block file";
            return std::nullopt;
        }
    }
    std::uint64_t next = 2;
    if (!light) {  // C5: an empty (new or deleted) store is rebuilt by replaying every block
        if (!seedStore()) return std::nullopt;
    } else {
        if (!e.decodeState(*light, error)) return std::nullopt;  // C7: another chain or format is refused here
        if (const auto scrub = view.get(state::Table::Meta, kScrubKey)) e.scrub_ = decodeScrub(*scrub);
        e.ledger_.useState(std::move(view));
        e.persistent_state_ = true;
        e.ledger_.attachRowIndex(store->rowIndex());  // the state names the rows by count and digest
        if (!e.ledger_.verifyRowIndex(error)) return std::nullopt;
        if (e.height_ < 2 || e.height_ > store->blockCount()) {  // C6
            error = "the state store is ahead of the block file (state at height " + std::to_string(e.height_) +
                    ", " + std::to_string(store->blockCount()) + " blocks); restore the block file or delete " +
                    directory + "/state to rebuild it";
            return std::nullopt;
        }
        Block anchor;
        if (!readBlock(e.height_ - 1, anchor)) return std::nullopt;
        if (blockHash(anchor.header) != e.tip_ || anchor.header.height != e.height_) {
            error = "the state store does not match the block file";
            return std::nullopt;
        }
        next = e.height_;  // C2: the blocks after the committed state are replayed
        e.blocks_.push_back(std::move(anchor));  // B3.7: the last block stays in memory (blocks() is never empty)
    }
    // Ring batches: before main block h, the batch with open height h (batches up to the snapshot are
    // in its state; one decided after the last block is applied at the end).
    std::uint64_t ring_next = 0;
    while (ring_next < rings.count() && rings.height(ring_next) <= e.height_) ++ring_next;
    if (light && ring_next > 0 && rings.height(ring_next - 1) == e.height_) {  // and so does its ring batch (B3.7)
        Bytes raw;
        RingBatch batch;
        std::string inner;
        if (!rings.read(ring_next - 1, raw, error)) return std::nullopt;
        if (!decode(raw, batch, policy.limits.max_text, inner) || batch.open_height != e.height_) {
            error = "rings file corrupt at frame " + std::to_string(ring_next - 1) + ": " + inner;
            return std::nullopt;
        }
        e.ring_batches_.push_back(std::move(batch));
    }
    if (e.last_ring_batch_ != 0 && (ring_next == 0 || rings.height(ring_next - 1) != e.last_ring_batch_)) {
        error = "rings file does not reach the state store";  // the state's last ring batch must be in the file
        return std::nullopt;
    }
    std::optional<RingBatch> replayed_batch;  // T1a: the batch ringBatchFor applied for the next height, if any
    auto ringBatchFor = [&](std::uint64_t h) {
        replayed_batch.reset();
        if (ring_next >= rings.count() || rings.height(ring_next) != h) return true;
        Bytes raw;
        RingBatch batch;
        std::string inner;
        if (!rings.read(ring_next, raw, error)) return false;
        if (!decode(raw, batch, policy.limits.max_text, inner) || batch.open_height != h) {
            error = "rings file corrupt at frame " + std::to_string(ring_next) + ": " + inner;
            return false;
        }
        if (!e.applyRingBatch(batch, /*append=*/false, error)) {
            error = "ring batch at open height " + std::to_string(h) + ": " + error;
            return false;
        }
        if (replayed) replayed_batch = std::move(batch);
        ++ring_next;
        return true;
    };
    for (std::uint64_t i = next; i < store->blockCount(); ++i) {
        Block b;
        if (!ringBatchFor(e.height_ + 1) || !readBlock(i, b) || !e.applyBlock(b, error)) return std::nullopt;
        if (replayed && !replayed(e, b, replayed_batch, error)) return std::nullopt;  // T1a
    }
    if (!ringBatchFor(e.height_ + 1)) return std::nullopt;
    if (ring_next != rings.count()) {
        error = "rings file is ahead of the block file";
        return std::nullopt;
    }
    e.store_ = store;
    return e;
}

// ---------------------------------------------------------------- hooks for consensus (A3-1)

Engine Engine::scratch() const {
    // A dry run needs the state but not the block history, which would make every check O(height).
    // The history is moved aside for the copy and restored; Engine is single-threaded.
    auto& self = const_cast<Engine&>(*this);
    std::vector<Block> history;
    std::vector<RingBatch> ring_history;
    history.swap(self.blocks_);
    ring_history.swap(self.ring_batches_);
    Engine copy = *this;
    self.blocks_.swap(history);
    self.ring_batches_.swap(ring_history);
    copy.store_.reset();  // dry runs must never touch the store
    copy.persist_rows_ = false;  // nor the row index (rows stay in the copy's memory)
    copy.persistent_state_ = false;  // nor the state store (the copy's view is in memory)
    return copy;
}

void Engine::swapHeavy(Heavy& h) {
    blocks_.swap(h.blocks);
    ring_batches_.swap(h.ring_batches);
    std::swap(ledger_, h.ledger);
    std::swap(registry_, h.registry);
    pending_works_.swap(h.pending_works);
    std::swap(checked_works_, h.checked_works);  // kept by dry runs: it is not state
    std::swap(full_work_checks_, h.full_work_checks);
}

// B3.8 (b3.7-measurements.md section 6, problem 1). The savepoint is a copy of the light members
// only (mempools, governance tallies, the parameter table, frontiers, ...); the heavy ones are
// journaled while f runs: the asset ledger and the ring registry log every key they change, the
// engine logs its own maps and sets, blocks and ring batches are only appended to (truncated
// afterwards), and the queued works are set aside (a batch only removes recorded ones). The store
// and the row index are detached, so nothing reaches disk. Then everything is put back, also if f
// throws. The result is exactly that of running f on scratch(): see the "dryrun" test.
bool Engine::dryRun(const std::function<bool(Engine&)>& f) const {
    if (copy_dry_runs_) {
        Engine copy = scratch();
        return f(copy);
    }
    auto& self = const_cast<Engine&>(*this);  // restored before returning; Engine is single-threaded
    Heavy heavy;
    self.swapHeavy(heavy);
    std::optional<Engine> saved;
    try {
        saved.emplace(self);
    } catch (...) {
        self.swapHeavy(heavy);
        throw;
    }
    self.swapHeavy(heavy);
    const std::size_t blocks = blocks_.size(), batches = ring_batches_.size();
    std::vector<PendingWork> works;
    works.swap(self.pending_works_);
    self.store_.reset();
    self.persist_rows_ = false;
    self.persistent_state_ = false;  // no commit and no trimming of blocks_ inside a dry run (restored with the light members)
    self.ledger_.beginJournal();
    self.registry_.beginJournal();
    auto restore = [&] {
        self.ledger_.rollbackJournal();
        self.registry_.rollbackJournal();
        self.blocks_.erase(self.blocks_.begin() + static_cast<std::ptrdiff_t>(blocks), self.blocks_.end());
        self.ring_batches_.erase(self.ring_batches_.begin() + static_cast<std::ptrdiff_t>(batches), self.ring_batches_.end());
        self.pending_works_.swap(works);
        Heavy kept;
        self.swapHeavy(kept);
        self = std::move(*saved);  // the light members as they were (its heavy ones are empty)
        self.swapHeavy(kept);
    };
    bool ok = false;
    try {
        ok = f(self);
    } catch (...) {
        restore();
        throw;
    }
    restore();
    return ok;
}

AcceptedPrime Engine::acceptedFrom(const PrimeSubmission& prime) {
    AcceptedPrime accepted;
    accepted.prime = prime.prime;
    accepted.witness = prime.witness;
    accepted.factors = prime.factors;
    accepted.steps = prime.steps;
    accepted.curve_items = prime.curve_items;
    accepted.provider = prime.provider;
    accepted.submission_hash = submissionHash(prime);  // covers the signature bytes
    return accepted;
}

std::optional<RangeSubmission> Engine::bestPendingRange() const {
    const Pending* best = nullptr;
    std::string ignored;
    for (const auto& p : pending_) {
        if (p.range.end <= accepted_frontier_ || !validateRange(p.range, ignored)) continue;
        if (!best || p.range.end > best->range.end || (p.range.end == best->range.end && p.arrival < best->arrival))
            best = &p;
    }
    if (!best) return std::nullopt;
    return best->range;
}

bool Engine::applyDecidedRange(const RangeSubmission& range, std::string& error) {
    if (!validateRange(range, error)) return false;
    if (!range.public_key.empty() && !registerKey(range.provider, range.public_key, error)) return false;
    AcceptedRange accepted;
    accepted.provider = range.provider;
    accepted.accepted_start = accepted_frontier_ + 1;
    accepted.end = range.end;
    accepted.submission_hash = submissionHash(range);
    const Integer offset = accepted.accepted_start - range.start;
    accepted.divisors.assign(range.divisors.begin() + static_cast<std::ptrdiff_t>(offset.get_ui()), range.divisors.end());
    applyAccepted(accepted);
    // F9 (A3.2 N3): queued ranges that end at or below the new accepted frontier no longer apply.
    std::erase_if(pending_, [&](const Pending& p) {
        if (p.hash == accepted.submission_hash) return true;
        if (p.range.end > accepted_frontier_) return false;
        ++drops_.ranges;
        return true;
    });
    return true;
}

std::set<Hash256> Engine::mempoolHashes() const {
    std::set<Hash256> out;
    for (const auto& p : pending_) out.insert(sha3(encode(p.range)));
    for (const auto& p : pending_primes_) out.insert(sha3(encode(p)));
    for (const auto& t : pending_transfers_) out.insert(sha3(encode(t)));
    for (const auto& g : pending_governance_) out.insert(sha3(encode(g)));
    for (const auto& c : pending_ring_commits_) out.insert(sha3(encode(c)));
    for (const auto& p : pending_ring_payees_) out.insert(sha3(encode(p)));
    for (const auto& v : pending_ring_reveals_) out.insert(sha3(encode(v)));
    for (const auto& w : pending_works_) out.insert(sha3(encode(w.work)));
    for (const auto& n : pending_notes_) out.insert(sha3(encode(n)));
    for (const auto& b : pending_banks_) out.insert(sha3(encode(b)));
    for (const auto& z : pending_puzzles_) out.insert(sha3(encode(z)));
    for (const auto& c : pending_cash_) out.insert(sha3(encode(c)));
    return out;
}

bool Engine::submitPrime(const PrimeSubmission& s, std::string& error) {
    if (s.version != kVersion1) { error = "unsupported prime version"; return false; }
    if (s.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (s.anchor != tip_) { error = "prime is not anchored to the current tip"; return false; }
    if (!checkSigned(primeSigningPayload(s), s.provider, s.public_key, s.signature, error)) return false;
    const Hash256 h = submissionHash(s);
    for (const auto& p : pending_primes_)
        if (submissionHash(p) == h) return true;
    pending_primes_.push_back(s);
    return true;
}

std::optional<PrimeSubmission> Engine::bestPendingPrime() const {
    // The first prime whose cheap checks pass and then whose curve work passes: curve work is checked
    // only for the submission about to be used, one at a time, and a refused one is remembered for the tip.
    std::string ignored;
    for (const auto& p : pending_primes_)
        if (validatePrime(p, ignored) && checkCurveWork(p.provider, p.curve_items, ignored)) return p;
    return std::nullopt;
}

std::optional<Engine::PrimeContents> Engine::buildPrimeContents(const PrimeSubmission& prime, std::string& error,
                                                                const Bytes& signers) const {
    PrimeContents candidates;
    candidates.transfers = byFee(pending_transfers_);
    candidates.governance = pending_governance_;
    candidates.ring_commits = pending_ring_commits_;
    candidates.ring_payees = pending_ring_payees_;
    candidates.notes = byFee(pending_notes_);
    candidates.banks = byFee(pending_banks_);
    candidates.puzzles = pending_puzzles_;
    candidates.cash = pending_cash_;
    candidates.signers = signers;
    PrimeContents out;
    out.signers = signers;
    const bool ok = dryRun([&](Engine& sim) {
        if (!sim.validatePrime(prime, error)) return false;
        if (!prime.public_key.empty() && !sim.registerKey(prime.provider, prime.public_key, error)) return false;
        const auto block = sim.closeAccepted(acceptedFrom(prime), candidates, /*strict=*/false, error);
        if (!block) return false;
        out.transfers = block->transfers;
        out.governance = block->governance;
        out.ring_commits = block->ring_commits;
        out.ring_payees = block->ring_payees;
        out.notes = block->notes;
        out.banks = block->banks;
        out.refused = block->refused;
        out.puzzles = block->puzzles;
        out.cash = block->cash;
        for (const auto& c : block->cash)  // the sidecar: every spend's proof, in order
            if (cashHasProof(c.kind)) {
                const auto proof = sim.cashProof(c.proof_hash);
                if (!proof) { error = "a cash spend's proof is missing"; return false; }
                out.cash_proofs.push_back(*proof);
            }
        out.header_hash = blockHash(block->header);
        return true;
    });
    if (!ok) return std::nullopt;
    return out;
}

bool Engine::checkPrimeValue(const PrimeSubmission& prime, const PrimeContents& contents, std::string& error,
                             bool trust_cash_proofs) const {
    return dryRun([&](Engine& sim) {
        sim.cash_trust_proofs_ = trust_cash_proofs;
        if (!sim.validatePrime(prime, error)) return false;
        if (!prime.public_key.empty() && !sim.registerKey(prime.provider, prime.public_key, error)) return false;
        const auto block = sim.closeAccepted(acceptedFrom(prime), contents, /*strict=*/true, error);
        if (!block) return false;
        if (blockHash(block->header) != contents.header_hash) { error = "prime value: header hash does not match"; return false; }
        return true;
    });
}

std::optional<Block> Engine::applyDecidedPrime(const PrimeSubmission& prime, const PrimeContents& contents,
                                               std::string& error) {
    if (!validatePrime(prime, error)) return std::nullopt;
    if (!prime.public_key.empty() && !registerKey(prime.provider, prime.public_key, error)) return std::nullopt;
    const std::size_t ranges_waiting = pending_.size();
    std::size_t primes_waiting = 0;
    for (const auto& p : pending_primes_) primes_waiting += submissionHash(p) == submissionHash(prime) ? 0 : 1;
    // Cash step 3: a decided value's spends were checked with their proofs by the quorum (and by this
    // validator when it took part), so applying it does not need them again.
    cash_trust_proofs_ = true;
    auto block = closeAccepted(acceptedFrom(prime), contents, /*strict=*/true, error);
    cash_trust_proofs_ = false;
    if (!block) return std::nullopt;
    if (blockHash(block->header) != contents.header_hash) {  // checked before deciding; a mismatch here is a bug
        error = "decided prime value: header hash does not match the sealed block";
        return std::nullopt;
    }
    // Mempool revalidation against the new finalized state (F9): drop what is now included or stale.
    // A3.2 N3: what is dropped without being included is counted (drops_). Ranges and the other primes
    // were anchored to the previous tip, so none of them applies any more (closeAccepted cleared them).
    drops_.ranges += ranges_waiting;
    drops_.primes += primes_waiting;
    std::set<Hash256> included;
    for (const auto& t : block->transfers) included.insert(sha3(encode(t)));
    const u128 max_outputs = parameter(Param::MaxOutputs);
    const u128 max_memo = parameter(Param::MaxMemoBytes);
    std::erase_if(pending_transfers_, [&](const Transfer& t) {
        if (included.count(sha3(encode(t)))) return true;
        // A3.2 N3: a stale nonce, or a form a voted parameter now refuses (no signature check again:
        // the signature was checked on arrival and does not depend on the parameters).
        if (t.nonce > nonce(t.sender) && !(t.fee < leastFee(t)) && t.outputs.size() <= max_outputs &&
            t.memo.size() <= max_memo)
            return false;
        ++drops_.transfers;
        return true;
    });
    // At most [8] waiting (a vote may have lowered it): the latest arrivals go first.
    if (const auto cap = static_cast<std::size_t>(parameter(Param::TransfersPerBlock)); pending_transfers_.size() > cap) {
        drops_.transfers += pending_transfers_.size() - cap;
        pending_transfers_.resize(cap);
    }
    std::set<Hash256> included_gov;
    for (const auto& g : block->governance) included_gov.insert(sha3(encode(g)));
    std::erase_if(pending_governance_, [&](const GovernanceTx& g) {
        if (included_gov.count(sha3(encode(g)))) return true;
        const bool stale =
            (g.kind == GovernanceTxKind::DoubleVote && banned_.count(sha3(g.signer_key))) ||
            (g.kind == GovernanceTxKind::Vote && (g.proposal.expiry_height <= height_ || g.proposal.sequence <= last_sequence_)) ||
            (g.kind == GovernanceTxKind::Ready &&
             (ready_.count(proposalId(g.proposal)) ||
              readyDead(proposalId(g.proposal), g.proposal.expiry_height, g.proposal.sequence, height_ + 1)));
        drops_.governance += stale ? 1 : 0;
        return stale;
    });
    // B3.4: drop included ring records, stale nonces, and reveals that no longer match.
    std::set<Hash256> included_ring;
    for (const auto& c : block->ring_commits) included_ring.insert(sha3(encode(c)));
    for (const auto& p : block->ring_payees) included_ring.insert(sha3(encode(p)));
    std::erase_if(pending_ring_commits_, [&](const RingCommit& c) {
        if (included_ring.count(sha3(encode(c)))) return true;
        const bool stale = c.nonce <= nonce(c.discoverer);
        drops_.ring_commits += stale ? 1 : 0;
        return stale;
    });
    std::erase_if(pending_ring_payees_, [&](const RingPayee& p) {
        if (included_ring.count(sha3(encode(p)))) return true;
        const RingEntry* r = registry_.ring(p.ring);
        const bool stale = !r || p.nonce <= nonce(r->payees.back().second);
        drops_.ring_payees += stale ? 1 : 0;
        return stale;
    });
    // M2: drop included notes and stale nonces.
    std::set<Hash256> included_notes;
    for (const auto& n : block->notes) included_notes.insert(sha3(encode(n)));
    // Also drop those the new state refuses (a claim on a note that was paid meanwhile, ...), unless a
    // waiting issue or endorsement may still change their note: they would wait forever and hold a slot.
    std::set<Hash256> refused_notes;
    for (const auto& n : pending_notes_) {
        std::string reason;
        if (!included_notes.count(sha3(encode(n))) && !noteStateOpen(n, pending_notes_) && !checkNoteState(n, height_ + 1, reason))
            refused_notes.insert(sha3(encode(n)));
    }
    std::erase_if(pending_notes_, [&](const NoteTx& n) {
        const Hash256 hash = sha3(encode(n));
        if (included_notes.count(hash)) return true;
        const bool drop = n.nonce <= nonce(n.signer) || refused_notes.count(hash);
        drops_.notes += drop ? 1 : 0;
        return drop;
    });
    std::set<Hash256> included_banks;  // M3: as notes
    for (const auto& b : block->banks) included_banks.insert(sha3(encode(b)));
    std::erase_if(pending_banks_, [&](const BankTx& b) {
        if (included_banks.count(sha3(encode(b)))) return true;
        const bool stale = b.nonce <= nonce(b.signer);
        drops_.banks += stale ? 1 : 0;
        return stale;
    });
    std::set<Hash256> included_cash;  // cash step 3: included (stale ones go in rebuildWaiting)
    for (const auto& c : block->cash) included_cash.insert(sha3(encode(c)));
    std::erase_if(pending_cash_, [&](const CashTx& c) { return included_cash.count(sha3(encode(c))) > 0; });
    std::set<Hash256> included_puzzles;  // puzzles part 1: included, stale commit nonces, reveals of settled puzzles
    for (const auto& z : block->puzzles) included_puzzles.insert(sha3(encode(z)));
    std::erase_if(pending_puzzles_, [&](const PuzzleTx& z) {
        if (included_puzzles.count(sha3(encode(z)))) return true;
        const auto it = puzzles_.find(z.puzzle);
        const bool stale = it == puzzles_.end() ||
                           (it->second.status != Puzzle::Status::Open && it->second.status != Puzzle::Status::Opening) ||
                           (z.kind == PuzzleKind::Commit && z.nonce <= nonce(z.solver));
        drops_.puzzles += stale ? 1 : 0;
        return stale;
    });
    drops_.ring_reveals += std::erase_if(pending_ring_reveals_, [&](const RingReveal& v) {  // revealed in a batch, or expired
        std::string ignored;
        return !matchReveal(v, height_ + 1, ignored);
    });
    rebuildWaiting();
    pending_primes_.clear();
    return block;
}

}  // namespace primechain::next
