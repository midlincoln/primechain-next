// B3.5: mining rings. Specification: docs/ring-records.md section 3 (RING_WORK, segments and
// their checks, no padding, ring batch, ring block, extension_root) and section 5 (the row index
// on disk); docs/rings-design.md R7 (segments), R8/R9 (row types), R10 (no padding, generator size
// as a policy tool, parameter 65), R13 (the row is the payout record); docs/protocol-parameters.md
// rule A4 (issuance per ring prime, backlog share for primes older than the ring).
//
// Everything here runs for the next main block h = height_ + 1 with the parameters in force at h.
//
// Small rules chosen here (proposed, not agreed; listed in next/README.md):
//  - At most one ring batch per main block (open height h). R1 allows one between two main
//    decisions; ranges are main decisions too, but they do not change what a batch may record.
//  - A ring batch is applied before main block h's prime; its rows count from h, and the ring
//    records it advances (frontier, tip) are in block h's extension_root.
//  - Competing segments (R7, D4): at the ring's next prime the queued work reaching furthest wins,
//    ties by arrival; its segments from there on are accepted (the "tail"), then the next position.
//  - A batch carries the signed works its groups name; a group must name a work whose miner it
//    credits and whose consecutive segments it copies from the group's start. Unnamed works are
//    refused, so the value is canonical. The rings file keeps the attribution and the work hash,
//    not the signature (D15), as blocks do for ranges.
//  - Every row of a segment is recorded, inert rows too (one row per main-chain prime, R7).
//  - A work is checked in full when submitted and queued until each of its segments is recorded.
//  - The proposer fills a batch ring by ring and stops at the first group that would exceed the
//    ring batch size limit (parameter 35). B3.8: it also stops before the first segment that would
//    take the batch over its cost budget (parameter 67), so a group may carry only the first segments
//    of its work (the rest stays queued); and it starts at ring (h mod open rings) and goes round, so
//    a tight budget does not always serve the same rings first (the blocks are then put in ring order).
//    At each position it still takes the work that reaches furthest (ties by arrival), which is the one
//    with the most rows behind one signature from there.
//  - B3.8, cost (parameters 67-71, proposed): works attached x [68] + rows x [69] + for each generator
//    ceil(b^2 / 16,384) x [70], b the bytes of its larger coefficient (the norm and the unit products
//    multiply them) + for each reveal ceil(certificate bytes / 64) x [71] (the verifier's cost is
//    linear in the certificate: one generator check per prime below the Minkowski bound, each bounded by
//    parameter 30). Over the budget the batch is invalid, unless it has a single item (one reveal or
//    one segment): every valid reveal and segment can then be recorded, alone if need be, and no rule
//    has to tie the budget to parameters 29-32 and 65 (a maximal reveal of 256 KB would need ~5 x 10^5 units).
//  - B3.8: a work is checked in full (signature, segments) once per node. A positive result stays
//    true while the limits it used are unchanged: rings are never removed and their identity never
//    changes, keys are never unregistered, and a complete segment stays complete as the chain grows.
//    So a work whose hash was checked under the same limits is taken from the cache (bounded,
//    oldest dropped first; an entry is dropped once its work is recorded). Refusals are not cached.
//
// B3.6 (consensus; rings-design R1, R2, R5; ring-records section 3). Agreed: the batch is the third
// kind of decision; it carries the RING_REVEALs; batches touching a paused ring are refused, and
// every batch under a pause of all rings (parameter 36). Proposed here:
//  - In a batch, the ring blocks are applied first, then the reveals in order, then the R5
//    openings for h (openRings); so a ring opened by a batch is mined from the next batch on.
//    Expiry stays with the main block (expireCommits in the prime's ring step).
//  - An unmatched reveal (no unexpired sealed commit, or a commit referenced twice) makes the
//    batch invalid; a matched reveal whose certificate fails is included and forfeits (B3.4).
//  - The proposer puts the reveals in first, in arrival order (they have a deadline), then the
//    ring blocks, all within parameter 35; a batch may carry reveals only, or ring blocks only.
//  - The hash of the decided batch is a leaf of block h's extension_root (extensionLeaves).
#include "primechain_next/engine.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>

namespace primechain::next {

SegmentLimits Engine::segmentLimitsAt(std::uint64_t h) const {
    return {static_cast<std::uint64_t>(parameterAt(Param::SegmentPaidRows, h)),
            static_cast<std::uint64_t>(parameterAt(Param::SegmentInertRows, h)),
            static_cast<std::uint64_t>(parameterAt(Param::GeneratorBytes, h))};
}

Integer Engine::nextChainPrime(const Integer& q) const {
    const auto it = primes_.upper_bound(q);
    return it == primes_.end() ? Integer(0) : *it;
}

std::vector<Integer> Engine::chainPrimesFrom(const Integer& start, std::size_t n) const {
    std::vector<Integer> out;
    for (auto it = primes_.lower_bound(start); it != primes_.end() && out.size() < n; ++it) out.push_back(*it);
    return out;
}

// Consecutive complete segments of `ring` from `start` (R7, R9, R10, parameter 65).
bool Engine::checkSegments(const RingEntry& ring, const std::vector<Segment>& segments, const Integer& start,
                           const SegmentLimits& limits, std::vector<Integer>& lasts, std::string& error) const {
    lasts.clear();
    Integer pos = start;
    for (const auto& s : segments) {
        if (pos == 0 || s.start != pos) { error = "segments are not consecutive"; return false; }
        const auto primes = chainPrimesFrom(pos, s.rows.size() + 1);
        std::vector<RingPrime> found;
        if (!checkSegment(ring.d, ring.unit, ring.number, s, primes, limits, found, error)) return false;
        lasts.push_back(primes[s.rows.size() - 1]);
        pos = primes.size() > s.rows.size() ? primes[s.rows.size()] : Integer(0);
    }
    return true;
}

Engine::WorkCheckLimits Engine::workCheckLimits(std::uint64_t h) const {
    return {parameterAt(Param::SegmentPaidRows, h), parameterAt(Param::SegmentInertRows, h), parameterAt(Param::GeneratorBytes, h),
            parameterAt(Param::SegmentsPerSignature, h), parameterAt(Param::MiningMessageBytes, h)};
}

void Engine::WorkCache::put(const Hash256& h, CheckedWork c) {
    if (entries.count(h)) { entries[h] = std::move(c); return; }
    if (entries.size() >= kMax && !order.empty()) {
        entries.erase(order.front());
        order.erase(order.begin());
    }
    entries.emplace(h, std::move(c));
    order.push_back(h);
}

std::size_t Engine::checkedWorks() const { return checked_works_.entries.size(); }

void Engine::WorkCache::drop(const Hash256& h) {
    if (!entries.erase(h)) return;
    order.erase(std::find(order.begin(), order.end(), h));
}

bool Engine::checkRingWork(const RingWork& w, PendingWork& out, std::string& error) const {
    const std::uint64_t h = height_ + 1;
    // B3.8: a work already checked in full under the same limits (problem 5 of B3.7).
    const Hash256 hash = ringWorkHash(w);
    const WorkCheckLimits limits = workCheckLimits(h);
    if (const auto it = checked_works_.entries.find(hash);
        work_cache_on_ && it != checked_works_.entries.end() && it->second.limits == limits) {
        const RingEntry* ring = registry_.byId(w.ring_id);
        if (ring && ring->number == it->second.ring && (!w.public_key.empty() || keys_.count(w.miner))) {
            out.work = w;
            out.hash = hash;
            out.ring = it->second.ring;
            out.starts = it->second.starts;
            out.lasts = it->second.lasts;
            return true;
        }
    }
    if (w.version != kVersion1) { error = "unsupported ring work version"; return false; }
    if (w.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (w.miner.empty()) { error = "missing miner"; return false; }
    const RingEntry* ring = registry_.byId(w.ring_id);
    if (!ring) { error = "unknown ring"; return false; }
    if (w.segments.empty() || w.segments.size() > parameterAt(Param::SegmentsPerSignature, h)) {
        error = "segments per signature out of bounds";
        return false;
    }
    if (encode(w).size() > parameterAt(Param::MiningMessageBytes, h)) { error = "ring work exceeds the size limit"; return false; }
    for (const auto& s : w.segments)
        if (s.version != kVersion1 || s.ring_id != w.ring_id) { error = "segment is for another ring"; return false; }
    if (w.segments.front().start != w.start) { error = "first segment does not begin at the work's start"; return false; }
    ++full_work_checks_;
    if (!checkSigned(ringWorkSigningPayload(w), w.miner, w.public_key, w.signature, error)) return false;
    if (!checkSegments(*ring, w.segments, w.start, segmentLimitsAt(h), out.lasts, error)) return false;
    out.work = w;
    out.hash = hash;
    out.ring = ring->number;
    out.starts.clear();
    for (const auto& s : w.segments) out.starts.push_back(s.start);
    if (work_cache_on_) checked_works_.put(hash, {limits, out.ring, out.starts, out.lasts});
    return true;
}

bool Engine::submitRingWork(const RingWork& w, std::string& error) {
    // B3.8: a duplicate is refused before any check (a re-gossiped work costs one hash).
    const Hash256 hash = ringWorkHash(w);
    for (const auto& q : pending_works_)
        if (q.hash == hash) { error = "ring work already queued"; return false; }
    PendingWork p;
    if (!checkRingWork(w, p, error)) return false;
    if (p.lasts.back() <= registry_.ring(p.ring)->frontier) { error = "every segment is already recorded"; return false; }
    p.arrival = ++arrivals_works_;
    pending_works_.push_back(std::move(p));
    return true;
}

namespace {

u128 ceilDiv(u128 a, u128 b) { return (a + b - 1) / b; }

std::size_t coefficientBytes(const Integer& v) { return integerMagnitude(v < 0 ? Integer(-v) : v).size(); }

std::uint64_t generatorUnits(const QuadElement& g) {  // ceil(b^2 / 16,384), b the larger coefficient's bytes
    const u128 b = std::max<std::size_t>({std::size_t{1}, coefficientBytes(g.c0), coefficientBytes(g.c1)});
    return static_cast<std::uint64_t>(ceilDiv(b * b, 16384));
}

}  // namespace

Engine::RingBatchCostOf Engine::ringBatchCost(const RingBatch& batch, std::uint64_t h) const {
    RingBatchCostOf c;
    std::set<Hash256> works;
    for (const auto& b : batch.blocks)
        for (const auto& g : b.groups) {
            works.insert(g.work_hash);
            for (const auto& s : g.segments) {
                ++c.items;
                c.rows += s.rows.size();
                c.generators += s.generators.size();
                for (const auto& gen : s.generators) c.generator_units += generatorUnits(gen);
            }
        }
    c.works = works.size();
    for (const auto& r : batch.reveals) {
        ++c.items;
        ++c.reveals;
        c.certificate_chunks += static_cast<std::uint64_t>(ceilDiv(r.certificate.size(), 64));
    }
    c.cost = u128(c.works) * parameterAt(Param::RingCostSignature, h) + u128(c.rows) * parameterAt(Param::RingCostRow, h) +
             u128(c.generator_units) * parameterAt(Param::RingCostGenerator, h) +
             u128(c.certificate_chunks) * parameterAt(Param::RingCostCertificate, h);
    return c;
}

std::size_t Engine::ringValueLimit(std::uint64_t height) const {
    if (ring_value_limit_for_testing_) return ring_value_limit_for_testing_;
    return static_cast<std::size_t>(parameterAt(Param::ValidatorMessageBytes, height)) - kValueMessageOverhead;
}

std::optional<Engine::RingBatchValue> Engine::buildRingBatch() const {
    const std::uint64_t h = height_ + 1;
    if (last_ring_batch_ >= h || ringsPausedAt(h)) return std::nullopt;
    const std::size_t limit = static_cast<std::size_t>(parameterAt(Param::RingBatchBytes, h));
    const SegmentLimits limits = segmentLimitsAt(h);
    // B3.8: the cost budget (parameter 67) and its weights, in force at h.
    const u128 budget = parameterAt(Param::RingBatchCost, h), w_sig = parameterAt(Param::RingCostSignature, h),
               w_row = parameterAt(Param::RingCostRow, h), w_gen = parameterAt(Param::RingCostGenerator, h),
               w_cert = parameterAt(Param::RingCostCertificate, h);
    u128 cost = 0;
    std::size_t items = 0;
    bool single = false;  // the batch holds one item over the budget: nothing else may join it
    auto segmentCost = [&](const Segment& s) {
        u128 c = u128(s.rows.size()) * w_row;
        for (const auto& g : s.generators) c += u128(generatorUnits(g)) * w_gen;
        return c;
    };
    RingBatchValue v;
    v.batch.network_id = policy_.network_id;
    v.batch.open_height = h;
    v.batch.previous_main = tip_;
    // B3.6: the reveals first (each commit has a deadline), in arrival order, within the limits.
    std::set<std::pair<std::uint64_t, std::uint64_t>> revealed;
    for (const auto& r : pending_ring_reveals_) {
        if (single) break;
        std::string why;
        if (!matchReveal(r, h, why) || revealed.count({r.commit_height, r.commit_index})) continue;
        const u128 c = u128(ceilDiv(r.certificate.size(), 64)) * w_cert;
        if (cost + c > budget && items > 0) continue;  // a cheaper one may still fit
        RingBatch trial = v.batch;
        trial.reveals.push_back(r);
        if (encode(trial).size() > limit) continue;  // a smaller one may still fit
        revealed.insert({r.commit_height, r.commit_index});
        v.batch.reveals.push_back(r);
        cost += c;
        single = ++items == 1 && cost > budget;
    }
    std::vector<Hash256> used;
    // A3.2 N2: the batch and the works it attaches must fit a validator message ([72] minus the room
    // for the proposal's own fields), so every batch built can be sent; a single item always fits
    // (checkParameters: [72] >= [35] + [34] + 64 KB).
    const std::size_t value_limit = ringValueLimit(h);
    std::size_t works_bytes = 0;
    std::set<Hash256> excluded;  // works no longer valid (for example after a vote on parameter 65)
    bool full = single;
    // B3.8: the size of the batch is tracked as it grows; it is encoded in full only near the limit.
    std::size_t estimate = encode(v.batch).size();
    std::vector<std::pair<std::uint64_t, const RingEntry*>> order;  // from ring (h mod n) round
    for (const auto& [number, ring] : registry_.rings()) order.emplace_back(number, &ring);
    if (!order.empty()) std::rotate(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(h % order.size()), order.end());
    for (const auto& [number, ring_ptr] : order) {
        const RingEntry& ring = *ring_ptr;
        if (full) break;
        if (ring.paused) continue;
        RingBlock block;
        block.ring = number;
        block.previous = ring.tip;
        block.start = nextChainPrime(ring.frontier);
        Integer pos = block.start;
        while (pos != 0 && !full) {
            const PendingWork* best = nullptr;
            std::size_t best_j = 0;
            for (const auto& p : pending_works_) {
                if (p.ring != number || excluded.count(p.hash)) continue;
                for (std::size_t j = 0; j < p.starts.size(); ++j) {
                    if (p.starts[j] != pos) continue;
                    if (!best || p.lasts.back() > best->lasts.back() ||
                        (p.lasts.back() == best->lasts.back() && p.arrival < best->arrival)) {
                        best = &p;
                        best_j = j;
                    }
                }
            }
            if (!best) break;
            RingGroup g;
            g.miner = best->work.miner;
            g.work_hash = best->hash;
            g.segments.assign(best->work.segments.begin() + static_cast<std::ptrdiff_t>(best_j), best->work.segments.end());
            std::vector<Integer> lasts;
            std::string why;
            if (!checkSegments(ring, g.segments, pos, limits, lasts, why)) {
                excluded.insert(best->hash);
                continue;
            }
            // B3.8: as many of the group's segments as the cost budget and the size limit allow.
            const bool new_work = std::find(used.begin(), used.end(), best->hash) == used.end();
            std::size_t take = 0;
            u128 added = new_work ? w_sig : 0;
            std::size_t bytes = 0;
            for (; take < g.segments.size(); ++take) {
                const u128 c = segmentCost(g.segments[take]);
                const bool alone = items == 0 && take == 0;  // the batch's only item may exceed the budget
                if (cost + added + c > budget && !alone) break;
                added += c;
                bytes += encode(g.segments[take]).size();  // an upper bound of what it adds to the batch
                if (alone && cost + added > budget) { ++take; single = true; break; }
            }
            if (take == 0) { full = true; break; }
            g.segments.resize(take);
            const std::size_t overhead = 64 + g.miner.size() + 32 * 4;  // group and block headers, varints
            const std::size_t work_bytes = new_work ? encode(best->work).size() : 0;
            if (items > 0 && estimate + bytes + overhead + works_bytes + work_bytes > value_limit) { full = true; break; }
            if (estimate + bytes + overhead > limit) {  // near the limit: the exact size
                RingBatch trial = v.batch;
                RingBlock with = block;
                with.groups.push_back(g);
                trial.blocks.push_back(with);
                if (encode(trial).size() > limit) { full = true; break; }
            }
            estimate += bytes + overhead;
            works_bytes += work_bytes;
            cost += added;
            items += take;
            block.groups.push_back(std::move(g));
            if (new_work) used.push_back(best->hash);
            pos = nextChainPrime(lasts[take - 1]);
            if (single || take < best->starts.size() - best_j) { full = true; break; }  // stopped inside the work
        }
        if (!block.groups.empty()) v.batch.blocks.push_back(std::move(block));
    }
    std::sort(v.batch.blocks.begin(), v.batch.blocks.end(), [](const RingBlock& a, const RingBlock& b) { return a.ring < b.ring; });
    if (v.batch.blocks.empty() && v.batch.reveals.empty()) return std::nullopt;
    for (const auto& hash : used)
        for (const auto& p : pending_works_)
            if (p.hash == hash) { v.works.push_back(p.work); break; }
    return v;
}

bool Engine::checkRingBatch(const RingBatchValue& value, std::string& error) const {
    return dryRun([&](Engine& sim) { return sim.applyDecidedRingBatch(value, error); });  // B3.8: undo log
}

bool Engine::applyDecidedRingBatch(const RingBatchValue& value, std::string& error) {
    const std::uint64_t h = height_ + 1;
    // The signed works behind the groups: each attached once, each named by a group.
    std::map<Hash256, PendingWork> works;
    for (const auto& w : value.works) {
        PendingWork p;
        if (!checkRingWork(w, p, error)) { error = "attached ring work: " + error; return false; }
        if (!works.emplace(p.hash, std::move(p)).second) { error = "ring work attached twice"; return false; }
    }
    std::set<Hash256> named;
    for (const auto& b : value.batch.blocks) {
        const RingEntry* ring = registry_.ring(b.ring);
        if (!ring) { error = "unknown ring"; return false; }
        Integer pos = b.start;
        for (const auto& g : b.groups) {
            const auto it = works.find(g.work_hash);
            if (it == works.end()) { error = "a group names a work that is not attached"; return false; }
            const PendingWork& p = it->second;
            if (p.work.miner != g.miner) { error = "wrong miner credit: the work was signed by another miner"; return false; }
            if (p.ring != b.ring) { error = "the work is for another ring"; return false; }
            std::size_t j = 0;
            while (j < p.starts.size() && p.starts[j] != pos) ++j;
            if (j == p.starts.size() || g.segments.empty() || j + g.segments.size() > p.starts.size()) {
                error = "the group's segments are not in the work";
                return false;
            }
            for (std::size_t k = 0; k < g.segments.size(); ++k) {
                const Segment& s = p.work.segments[j + k];
                if (s.rows != g.segments[k].rows || s.generators != g.segments[k].generators) {
                    error = "the group's segments differ from the signed work";
                    return false;
                }
            }
            named.insert(g.work_hash);
            pos = nextChainPrime(p.lasts[j + g.segments.size() - 1]);
        }
    }
    if (named.size() != works.size()) { error = "a work is attached that no group names"; return false; }
    // A3.2 N2: the value must fit a validator message (see buildRingBatch).
    std::size_t total = encode(value.batch).size();
    for (const auto& w : value.works) total += encode(w).size();
    if (total > ringValueLimit(h)) {
        error = "ring batch and its works exceed the validator message size (parameter 72)";
        return false;
    }
    return applyRingBatch(value.batch, /*append=*/true, error, /*segments_checked=*/true);
}

bool Engine::checkCertifiedRingBatch(const RingBatch& batch, const std::vector<Hash256>& work_hashes, std::string& error) const {
    return dryRun([&](Engine& sim) { return sim.applyCertifiedRingBatch(batch, work_hashes, error); });
}

bool Engine::applyCertifiedRingBatch(const RingBatch& batch, const std::vector<Hash256>& work_hashes, std::string& error) {
    std::set<Hash256> named, attached;
    for (const auto& b : batch.blocks)
        for (const auto& g : b.groups) named.insert(g.work_hash);
    for (const auto& h : work_hashes)
        if (!attached.insert(h).second) { error = "ring work attached twice"; return false; }
    if (named != attached) { error = "the attached work hashes are not the works the groups name"; return false; }
    return applyRingBatch(batch, /*append=*/true, error);
}

bool Engine::applyRingBatch(const RingBatch& batch, bool append, std::string& error, bool segments_checked) {
    const std::uint64_t h = height_ + 1;
    if (batch.version != kVersion1) { error = "unsupported ring batch version"; return false; }
    if (batch.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (batch.open_height != h) { error = "ring batch is not for the next main block"; return false; }
    if (batch.previous_main != tip_) { error = "ring batch does not follow main block h - 1"; return false; }
    if (last_ring_batch_ >= h) { error = "one ring batch per main block"; return false; }
    if (ringsPausedAt(h)) { error = "all rings are paused"; return false; }
    if (batch.blocks.empty() && batch.reveals.empty()) { error = "empty ring batch"; return false; }
    if (encode(batch).size() > parameterAt(Param::RingBatchBytes, h)) { error = "ring batch exceeds the size limit"; return false; }
    // B3.8 (parameter 67): the cost budget, unless the batch is a single item.
    if (const RingBatchCostOf c = ringBatchCost(batch, h); c.items > 1 && c.cost > parameterAt(Param::RingBatchCost, h)) {
        error = "ring batch exceeds the cost budget (parameter 67)";
        return false;
    }
    const SegmentLimits limits = segmentLimitsAt(h);
    const std::uint64_t per_signature = static_cast<std::uint64_t>(parameterAt(Param::SegmentsPerSignature, h));
    struct Planned {
        std::uint64_t ring{0};
        Integer frontier;
        Hash256 tip{};
        std::vector<Row> rows;
    };
    std::vector<Planned> plan;
    std::uint64_t previous_ring = 0;
    for (const auto& b : batch.blocks) {
        const std::string where = "ring " + std::to_string(b.ring) + ": ";
        if (b.version != kVersion1) { error = where + "unsupported ring block version"; return false; }
        if (b.ring <= previous_ring) { error = where + "ring blocks out of order (one per ring)"; return false; }
        previous_ring = b.ring;
        const RingEntry* r = registry_.ring(b.ring);
        if (!r) { error = where + "unknown ring"; return false; }
        if (r->paused) { error = where + "ring is paused"; return false; }
        if (b.previous != r->tip) { error = where + "wrong previous ring block hash"; return false; }
        const Integer next = nextChainPrime(r->frontier);
        if (next == 0 || b.start != next) { error = where + "wrong start prime"; return false; }
        if (b.groups.empty()) { error = where + "empty ring block"; return false; }
        Planned p;
        p.ring = b.ring;
        p.tip = ringBlockHash(b);
        Integer pos = b.start;
        for (const auto& g : b.groups) {
            if (g.miner.empty() || g.segments.empty()) { error = where + "empty group"; return false; }
            if (g.segments.size() > per_signature) { error = where + "group exceeds the segments per signature"; return false; }
            for (Segment s : g.segments) {
                if (pos == 0) { error = where + "segment beyond the chain frontier"; return false; }
                s.ring_id = r->ring_id;
                s.start = pos;
                const auto primes = chainPrimesFrom(pos, s.rows.size() + 1);
                std::vector<RingPrime> found;
                if (!segments_checked && !checkSegment(r->d, r->unit, r->number, s, primes, limits, found, error)) {
                    error = where + error;
                    return false;
                }
                for (std::size_t k = 0; k < s.rows.size(); ++k) {
                    Row row;
                    row.ring = r->number;
                    row.q = primes[k];
                    row.height = h;
                    row.miner = g.miner;
                    const RowPrime over{s.rows[k] == RowType::Ramified ? 2u : 1u, {AssetId::main(primes[k])}};
                    if (s.rows[k] == RowType::Split) row.primes = {over, over};
                    else if (s.rows[k] == RowType::Ramified) row.primes = {over};
                    p.rows.push_back(std::move(row));
                }
                p.frontier = primes[s.rows.size() - 1];
                pos = primes.size() > s.rows.size() ? primes[s.rows.size()] : Integer(0);
            }
        }
        plan.push_back(std::move(p));
    }
    if (!checkReveals(batch.reveals, error)) return false;
    // Everything is checked: record the rows (R13: the row is the payout record) and advance the
    // ring records. The ledger refusing a checked row is a bug.
    for (const auto& p : plan) {
        for (const auto& row : p.rows)
            if (!ledger_.recordRow(row, error)) throw std::logic_error("ledger refused a checked row: " + error);
        registry_.advance(p.ring, p.frontier, p.tip);
    }
    // T1a: each new ring prime's issuance, as due to each address (R11, R13: computed from the rows).
    if (policy_.report_changes)
        for (const auto& p : plan)
            for (const auto& row : p.rows)
                for (std::uint32_t i = 0; i < row.primes.size(); ++i) {
                    const AssetId x{row.ring, row.q, i};
                    for (const auto& [a, amount] : ledger_.dues(x))
                        noteChange(BalanceChange::Kind::RingAward, a, x, false, amount, Hash256{}, Integer(0), Integer(0),
                                   /*fresh_asset=*/true);
                }
    // B3.6: then the reveals (refunds, forfeits) and the R5 openings for h.
    ringStep(h);
    for (const auto& r : batch.reveals)
        if (!applyRingReveal(r, error)) throw std::logic_error("a checked reveal does not apply: " + error);
    openRings();
    const std::size_t reveals_dropped = std::erase_if(pending_ring_reveals_, [&](const RingReveal& r) {
        std::string ignored;
        return !matchReveal(r, h, ignored);
    });
    if (!ledger_.journalActive()) drops_.ring_reveals += reveals_dropped;  // F9 counts (not in dry runs)
    last_ring_batch_ = h;
    open_batch_hash_ = ringBatchHash(batch);
    RingBatch kept = batch;  // as written to the rings file: segments without ring ID and start
    for (auto& b : kept.blocks)
        for (auto& g : b.groups)
            for (auto& s : g.segments) { s.ring_id = {}; s.start = 0; }
    ring_batches_.push_back(std::move(kept));
    const std::size_t works_dropped =
        std::erase_if(pending_works_, [&](const PendingWork& w) { return w.lasts.back() <= registry_.ring(w.ring)->frontier; });
    if (!ledger_.journalActive()) drops_.ring_works += works_dropped;  // F9 counts (not in dry runs)
    if (!ledger_.journalActive())  // B3.8: works recorded in full are not needed again (a dry run keeps them)
        for (const auto& b : batch.blocks)
            for (const auto& g : b.groups)
                if (const auto it = checked_works_.entries.find(g.work_hash);
                    it != checked_works_.entries.end() && it->second.lasts.back() <= registry_.ring(b.ring)->frontier)
                    checked_works_.drop(g.work_hash);
    // D19 order: the batch is durable in the rings file before its rows reach the row index.
    if (append && store_ && !store_->rings().append(h, encode(batch), error))
        throw std::runtime_error("persistence failure: " + error);
    if (persist_rows_ && !ledger_.flushRows(error)) throw std::runtime_error("persistence failure: " + error);
    return true;
}

Engine::StoreBytes Engine::storeBytes() const {
    StoreBytes out;
    if (!store_) return out;
    out.blocks = store_->blockBytes();
    out.rings = store_->rings().bytes();
    out.rows = store_->rowIndex() ? store_->rowIndex()->bytes() : 0;
    return out;
}

std::optional<Engine> Engine::replay(const Policy& policy, const Genesis& genesis, const std::vector<Block>& blocks,
                                     const std::vector<RingBatch>& batches, std::string& error) {
    Engine e(policy, genesis);
    if (blocks.size() < 2 || encode(blocks[0]) != encode(e.blocks_[0]) || encode(blocks[1]) != encode(e.blocks_[1])) {
        error = "genesis mismatch";
        return std::nullopt;
    }
    std::size_t next = 0;
    auto batchFor = [&](std::uint64_t h) {
        if (next < batches.size() && batches[next].open_height == h) {
            if (!e.applyRingBatch(batches[next], false, error)) {
                error = "ring batch at open height " + std::to_string(h) + ": " + error;
                return false;
            }
            ++next;
        }
        return true;
    };
    for (std::size_t i = 2; i < blocks.size(); ++i)
        if (!batchFor(e.height_ + 1) || !e.applyBlock(blocks[i], error)) return std::nullopt;
    if (!batchFor(e.height_ + 1)) return std::nullopt;
    if (next != batches.size()) {
        error = "ring batches do not fit the blocks";
        return std::nullopt;
    }
    return e;
}

}  // namespace primechain::next
