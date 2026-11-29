// B3.7 measurement: a persistent engine driven to a target height with many quadratic rings mined
// through RING_WORK and ring batches (the B3.5/B3.6 path), measuring memory, file sizes, time per
// ring batch and per main block, look-ups, restart and replay. Not a test: no ctest entry, built
// only on request (target primechain-next-ring-bench). Results: docs/b3.7-measurements.md.
//
// Usage: primechain-next-ring-bench --vectors quadratic_vectors_v2.txt --dir DIR --height H --rings N
//          [--report K] [--hooks] [--miners M] [--lookups L] [--max-unit-digits U] [--open-from B]
//          [--csv FILE] [--no-restart] [--no-replay] [--memory] [--min-segments S] [--param ID=VALUE]...
// --param ID=VALUE: a genesis parameter (by engine id, parameters.hpp), e.g. 41=100000000 for a cost
// budget that never binds (B3.8 calibration).
// --min-segments S: a miner submits a ring's work only once S complete segments are available
// (one signature for S segments); default 1, a work as soon as one segment is complete.
// --reopen: open an existing chain in DIR (for example a run stopped early) and measure restart,
// look-ups and replay only; --height must be at least its height.
// --memory: an in-memory engine (no files; rows stay in memory), for comparison only.
// The rings are the certificates of quadratic_vectors_v2.txt (B3.2): the imaginary ones first, then
// the real ones by increasing size of the certificate's unit (row generators are computed here, and
// the cost of that search grows with the unit). They are opened in waves of at most kappa per epoch
// (parameter 37), from block --open-from on, by commit and reveal.
//
// Main chain: one range and one closing prime per block (ML-DSA signed), as in the engine tests.
// Per block, in this order: new RING_WORKs (complete segments below the chain frontier) are
// submitted, the proposer's batch is built, checked (dry run on a copy) and applied, then the main
// block is closed (closeBlock, or with --hooks the consensus path buildPrimeContents,
// checkPrimeValue, applyDecidedPrime). Generator search and signing are the miners' work and are
// not counted in the node's times.
#include "primechain/crypto/signature.hpp"
#include "primechain_next/engine.hpp"
#include "primechain_next/merkle.hpp"
#include "quadratic_fields.hpp"

#include <malloc.h>
#include <sys/resource.h>
#include <time.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>

using namespace primechain::next;
namespace crypto = primechain::crypto;
namespace fs = std::filesystem;

namespace {

using namespace bench;

// Every timing is taken twice: wall clock and this thread's CPU time. On this shared host (nice 19,
// next to a live validator) the wall time includes waiting for the CPU and for fsync; the CPU time
// is what the node itself spends.
struct Clock {
    struct time_point { double wall_ns, cpu_ns; };
    static time_point now() {
        timespec c{};
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c);
        return {static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count()),
                c.tv_sec * 1e9 + static_cast<double>(c.tv_nsec)};
    }
};
double msSince(Clock::time_point t) { return (Clock::now().wall_ns - t.wall_ns) / 1e6; }
double cpuMsSince(Clock::time_point t) { return (Clock::now().cpu_ns - t.cpu_ns) / 1e6; }
double cpuUsSince(Clock::time_point t) { return (Clock::now().cpu_ns - t.cpu_ns) / 1e3; }

std::uint64_t statusKiB(const char* field) {
    std::ifstream status("/proc/self/status");
    std::string key;
    std::uint64_t value = 0;
    while (status >> key) {
        if (key == field) { status >> value; return value; }
        status.ignore(1 << 10, '\n');
    }
    return 0;
}
void resetPeak() { std::ofstream("/proc/self/clear_refs") << "5"; }  // resets VmHWM to the current RSS
std::uint64_t heapBytes() {
    const auto m = mallinfo2();
    return m.uordblks + m.hblkhd;
}

// ---------------------------------------------------------------- actors
struct Miner {
    crypto::SignatureKeyPair key;
    primechain::Address address;
};
Miner newMiner() {
    std::string error;
    auto key = crypto::generateProtocolSignatureKeyPair(error);
    require(key.has_value(), "key generation: " + error);
    return {*key, crypto::addressFromProtocolPublicKey(key->public_key)};
}
Bytes sign(const Miner& m, const Bytes& payload) {
    std::string error;
    auto s = crypto::signProtocolMessage(m.key.private_key, payload, error);
    require(s.has_value(), "signing: " + error);
    return *s;
}

struct Options {
    std::string vectors, dir, csv;
    std::uint64_t height{2000}, rings{10}, report{1000}, miners{16}, lookups{2000}, open_from{40};
    std::size_t max_unit_digits{12};
    std::uint64_t min_segments{1};
    bool hooks{false}, restart{true}, replay{true}, memory{false}, reopen{false};
    ParameterValues params;
};

struct BlockTimes {
    std::uint64_t height{0};
    double works_ms{0}, build_ms{0}, check_ms{0}, apply_ms{0}, main_ms{0}, range_ms{0};
    double prime_build_ms{0}, prime_check_ms{0}, prime_apply_ms{0};
    double works_cpu{0}, build_cpu{0}, check_cpu{0}, apply_cpu{0}, main_cpu{0}, apply_sys{0};
    // B3.8: one state_root computed after the block (outside the timed calls), so the main block can be
    // compared without it: closeBlock computes it once, the consensus path (--hooks) three times.
    double state_root_cpu{0};
    std::uint64_t rows{0}, batch_bytes{0}, works_bytes{0}, works{0};
    // B3.8: what the batch holds, as the cost budget counts it (parameters 67-71).
    std::uint64_t batch_cost{0}, batch_works{0}, batch_generators{0}, batch_generator_units{0}, batch_reveals{0}, batch_cert_kb{0};
};

struct Stat { double median{0}, p90{0}, p99{0}, max{0}, mean{0}; };
Stat stats(std::vector<double> v) {
    Stat s;
    if (v.empty()) return s;
    std::sort(v.begin(), v.end());
    auto at = [&](double p) { return v[std::min(v.size() - 1, static_cast<std::size_t>(p * static_cast<double>(v.size())))]; };
    s.median = at(0.5); s.p90 = at(0.9); s.p99 = at(0.99); s.max = v.back();
    double sum = 0;
    for (double x : v) sum += x;
    s.mean = sum / static_cast<double>(v.size());
    return s;
}
std::string fmt(double x, int prec = 2) {
    std::ostringstream o;
    o << std::fixed << std::setprecision(prec) << x;
    return o.str();
}

class Bench {
public:
    explicit Bench(Options o) : opt_(std::move(o)) { policy_.parameters = opt_.params; }

    void run() {
        const auto t_total = Clock::now();
        // Main-chain primes: block h closes the h-th prime (2 is block 1).
        const double n = static_cast<double>(opt_.height + 10);
        primes_ = sieve(static_cast<std::uint64_t>(n * (std::log(n) + std::log(std::log(n + 3)) + 2)) + 100);
        require(primes_.size() > opt_.height + 2, "sieve too small");
        if (opt_.reopen) {  // an existing chain (for example a run stopped early): restart, look-ups, replay
            std::string error;
            resetPeak();
            const auto t = Clock::now();
            engine_ = Engine::open(opt_.dir, policy_, genesis_, error);
            require(engine_.has_value(), "reopen: " + error);
            std::cout << "R\treopen existing chain at height " << e().height() << "\t" << fmt(msSince(t), 0) << " ms\tpeak "
                      << statusKiB("VmHWM:") / 1024 << " MiB\trows " << e().assets().rowCount() << "\n";
            reopened_ = true;
            checkpoint();
            lookups();
            if (opt_.restart) restart();
            if (opt_.replay) replay();
            return;
        }
        if (opt_.rings) {
            auto all = loadFields(opt_.vectors, opt_.max_unit_digits);
            require(all.size() >= opt_.rings, "only " + std::to_string(all.size()) + " certificates with units of at most " +
                                                  std::to_string(opt_.max_unit_digits) + " digits");
            all.resize(opt_.rings);
            fields_ = std::move(all);
            const auto t = Clock::now();
            for (auto& f : fields_) buildTable(f);
            std::cout << "# generator tables for " << fields_.size() << " fields: " << fmt(msSince(t), 0) << " ms\n";
        }
        for (std::size_t i = 0; i < 4; ++i) main_miners_.push_back(newMiner());
        for (std::size_t i = 0; i < opt_.miners; ++i) ring_miners_.push_back(newMiner());
        fs::remove_all(opt_.dir);
        fs::create_directories(opt_.dir);
        std::string error;
        resetPeak();
        if (opt_.memory) engine_.emplace(policy_, genesis_);  // rows, blocks and batches in memory, no files
        else engine_ = Engine::open(opt_.dir, policy_, genesis_, error);
        require(engine_.has_value(), "open: " + error);
        if (!opt_.csv.empty()) {
            csv_.open(opt_.csv);
            csv_ << "height,rings_open,rows,works,works_bytes,batch_bytes,works_ms,build_ms,check_ms,apply_ms,range_ms,main_ms,"
                    "prime_build_ms,prime_check_ms,prime_apply_ms,works_cpu,build_cpu,check_cpu,apply_cpu,main_cpu,state_root_cpu,"
                    "state_root_calls,batch_cost,batch_works,batch_generators,batch_generator_units,batch_reveals,batch_cert_chunks\n";
        }
        std::cout << "# height " << opt_.height << ", rings " << opt_.rings << ", miners " << opt_.miners << ", segments per work >= " << opt_.min_segments
                  << (opt_.hooks ? ", consensus hooks" : ", closeBlock") << ", dir " << opt_.dir << "\n";
        std::cout << "C\theight\trings\trows\tRSS_MiB\tHWM_MiB\theap_MiB\tledger_MiB\tregistry_KiB\tblocks_mem\tbatches_mem\t"
                     "blocks_MB\trings_MB\trows_MB\tchunks\thist\tB/row_rings\tB/row_index\text_root_us\tstate_root_us\tdryrun_copy_us/ledger_copy_us\t"
                     "batch_cpu_ms(med)\tbatch_cpu_ms(p90)\tmain_cpu_ms(med)\tmain_cpu_ms(p90)\trows/batch\tKB/batch\n";
        while (engine_->height() < opt_.height) step();
        checkpoint();
        lookups();
        std::cout << "# chain built in " << fmt(msSince(t_total) / 1000, 1) << " s, generator search " << fmt(gen_ms_ / 1000, 1)
                  << " s, signing " << fmt(sign_ms_ / 1000, 1) << " s (miner side)\n";
        summary();
        if (opt_.restart) restart();
        if (opt_.replay) replay();
    }

private:
    Options opt_;
    Policy policy_{};
    Genesis genesis_{};
    std::optional<Engine> engine_;
    std::vector<std::uint64_t> primes_;
    std::vector<Field> fields_;
    std::vector<Miner> main_miners_, ring_miners_;
    std::map<Hash256, std::size_t> ring_field_;      // ring ID -> field index
    std::vector<std::uint64_t> next_row_;            // per field: index into primes_ of the next unsubmitted row
    std::vector<int> stage_;                         // per field: 0 not committed, 1 committed, 2 revealed, 3 open
    std::vector<Hash256> commitment_;
    std::vector<BlockTimes> times_;
    std::ofstream csv_;
    double gen_ms_{0}, sign_ms_{0};
    bool reopened_{false};
    std::uint64_t generators_{0}, generator_bytes_{0};

    Engine& e() { return *engine_; }

    std::uint64_t frontierIndex() {  // index in primes_ of the chain frontier
        const auto f = e().chainFrontier().get_ui();
        return static_cast<std::uint64_t>(std::lower_bound(primes_.begin(), primes_.end(), f) - primes_.begin());
    }

    // R7 (default limits from the parameters): rows of the segment from primes_[from]; empty if
    // the segment is not complete at or below primes_[last].
    std::size_t segmentEnd(const Field& f, std::size_t from, std::size_t last, std::uint64_t paid_limit, std::uint64_t inert_limit) {
        std::uint64_t paid = 0;
        for (std::size_t k = from; k <= last; ++k) {
            const int kr = mpz_kronecker_ui(f.D.get_mpz_t(), primes_[k]);
            if (kr != -1) {
                if (++paid == paid_limit) return k + 1;
            } else if (paid > 0 || k + 1 - from == inert_limit) {
                return k + 1;
            }
        }
        return 0;
    }

    void submitWorks(BlockTimes& bt) {
        const std::uint64_t paid_limit = static_cast<std::uint64_t>(e().parameter(Param::SegmentPaidRows));
        const std::uint64_t inert_limit = static_cast<std::uint64_t>(e().parameter(Param::SegmentInertRows));
        const std::uint64_t per_sig = static_cast<std::uint64_t>(e().parameter(Param::SegmentsPerSignature));
        const std::size_t max_bytes = static_cast<std::size_t>(e().parameter(Param::MiningMessageBytes));
        const std::size_t last = frontierIndex();
        for (std::size_t k = 0; k < fields_.size(); ++k) {
            if (stage_[k] != 3) continue;
            const Field& f = fields_[k];
            const Miner& m = ring_miners_[k % ring_miners_.size()];
            RingWork w;
            w.network_id = e().policy().network_id;
            w.ring_id = f.id;
            w.miner = m.address;
            w.public_key = m.key.public_key;  // ring miners have no main-chain key: sent with each work
            std::size_t at = next_row_[k];
            if (opt_.min_segments > 1) {  // a miner who waits for several segments per signature
                std::size_t n = 0;
                for (std::size_t x = at; n < opt_.min_segments;) {
                    const std::size_t end = segmentEnd(f, x, last, paid_limit, inert_limit);
                    if (end == 0) break;
                    ++n;
                    x = end;
                }
                if (n < opt_.min_segments) continue;
            }
            const auto tg = Clock::now();
            while (w.segments.size() < per_sig) {
                const std::size_t end = segmentEnd(f, at, last, paid_limit, inert_limit);
                if (end == 0) break;
                Segment s;
                s.ring_id = f.id;
                s.start = Integer(static_cast<unsigned long>(primes_[at]));
                for (std::size_t j = at; j < end; ++j) {
                    const RowType t = rowType(f.D, Integer(static_cast<unsigned long>(primes_[j])));
                    s.rows.push_back(t);
                    if (t != RowType::Inert) {
                        s.generators.push_back(generatorFor(f, primes_[j]));
                        ++generators_;
                        generator_bytes_ += integerMagnitude(s.generators.back().c0 < 0 ? Integer(-s.generators.back().c0) : s.generators.back().c0).size() +
                                            integerMagnitude(s.generators.back().c1 < 0 ? Integer(-s.generators.back().c1) : s.generators.back().c1).size();
                    }
                }
                w.segments.push_back(std::move(s));
                if (encode(w).size() + 4000 > max_bytes) {  // room for the signature
                    w.segments.pop_back();
                    break;
                }
                at = end;
            }
            gen_ms_ += msSince(tg);
            if (w.segments.empty()) continue;
            w.start = w.segments.front().start;
            const auto ts = Clock::now();
            w.signature = sign(m, ringWorkSigningPayload(w));
            sign_ms_ += msSince(ts);
            std::string error;
            const auto t = Clock::now();
            const bool ok = e().submitRingWork(w, error);
            bt.works_ms += msSince(t);
            bt.works_cpu += cpuMsSince(t);
            require(ok, "ring work for D = " + std::to_string(f.d) + ": " + error);
            ++bt.works;
            bt.works_bytes += encode(w).size();
            next_row_[k] = at;
        }
    }

    void commitWave() {
        const std::uint64_t h = e().height() + 1;
        if (h < opt_.open_from) return;
        const std::uint64_t epoch = static_cast<std::uint64_t>(e().parameter(Param::EpochLength));
        const std::uint64_t kappa = static_cast<std::uint64_t>(e().parameter(Param::RingsPerEpoch));
        const std::uint64_t opened = e().rings().openedSince((h - 1) / epoch * epoch + 1);  // epochs are 1..N, N+1..2N
        bool in_flight = false, waiting = false;
        for (auto s : stage_) { in_flight |= s == 1 || s == 2; waiting |= s == 0; }
        if (getenv("BENCH_DEBUG") && waiting)
            std::cerr << "# commitWave h=" << h << " in_flight=" << in_flight << " opened=" << opened << " kappa=" << kappa << "\n";
        if (!waiting || in_flight || opened >= kappa) return;
        std::uint64_t room = kappa - opened;
        const Miner& founder = main_miners_[0];
        const Amount deposit = Amount::fromRaw(e().parameter(Param::RingDeposit));
        const Amount need = *deposit.add(Amount::fromRaw(e().parameter(Param::MinFee)));
        std::map<std::uint64_t, Amount> left;  // main prime -> founder's units not yet promised
        for (std::uint64_t p : primes_) {
            if (p > e().chainFrontier().get_ui()) break;
            const Amount b = e().balance(founder.address, Integer(static_cast<unsigned long>(p)));
            if (!(b < need)) left[p] = b;
        }
        std::uint64_t nonce = e().nonce(founder.address);
        for (std::size_t k = 0; k < fields_.size() && room > 0; ++k) {
            if (stage_[k] != 0) continue;
            std::uint64_t asset = 0;
            for (auto& [p, b] : left)
                if (!(b < need)) { asset = p; b = *b.sub(need); break; }
            if (asset == 0) {
                std::cerr << "# block " << h << ": the founder has no main prime left to fund a deposit\n";
                break;
            }
            RingCommit c;
            c.network_id = e().policy().network_id;
            c.discoverer = founder.address;
            c.commitment = ringCommitment(c.network_id, founder.address, salt(k), certificateHash(1, 1, fields_[k].certificate));
            c.deposit_asset = Integer(static_cast<unsigned long>(asset));
            c.deposit = deposit;
            c.nonce = ++nonce;
            if (!e().hasKey(founder.address)) c.public_key = founder.key.public_key;
            c.signature = sign(founder, ringCommitSigningPayload(c));
            std::string error;
            require(e().submitRingCommit(c, error), "commit: " + error);
            commitment_[k] = c.commitment;
            stage_[k] = 1;
            --room;
        }
    }
    static Bytes salt(std::size_t k) {
        Bytes s(kRingSaltBytes, 0x5a);
        s[0] = static_cast<std::uint8_t>(k);
        s[1] = static_cast<std::uint8_t>(k >> 8);
        return s;
    }
    void afterBlock(const Block& b) {
        for (std::size_t i = 0; i < b.ring_commits.size(); ++i)
            for (std::size_t k = 0; k < fields_.size(); ++k)
                if (stage_[k] == 1 && commitment_[k] == b.ring_commits[i].commitment) {
                    RingReveal v;
                    v.commit_height = b.header.height;
                    v.commit_index = i;
                    v.salt = salt(k);
                    v.certificate = fields_[k].certificate;
                    std::string error;
                    require(e().submitRingReveal(v, error), "reveal: " + error);
                    stage_[k] = 2;
                }
        for (std::size_t k = 0; k < fields_.size(); ++k)
            if (stage_[k] == 1) stage_[k] = 0;  // not included (for example kappa used up): commit again later
        for (std::size_t k = 0; k < fields_.size(); ++k)
            if (stage_[k] == 2 && e().rings().byId(fields_[k].id)) {
                stage_[k] = 3;
                next_row_[k] = 0;
            }
    }

    void step() {
        if (stage_.empty()) {
            stage_.assign(fields_.size(), 0);
            next_row_.assign(fields_.size(), 0);
            commitment_.assign(fields_.size(), {});
        }
        BlockTimes bt;
        bt.height = e().height() + 1;
        std::string error;
        if (!fields_.empty()) {
            commitWave();
            submitWorks(bt);
            auto t = Clock::now();
            const auto v = e().buildRingBatch();
            bt.build_ms = msSince(t);
            bt.build_cpu = cpuMsSince(t);
            if (v) {
                t = Clock::now();
                require(e().checkRingBatch(*v, error), "batch check: " + error);
                bt.check_ms = msSince(t);
                bt.check_cpu = cpuMsSince(t);
                const std::uint64_t rows_before = e().assets().rowCount();
                rusage ru0{}, ru1{};
                getrusage(RUSAGE_THREAD, &ru0);
                t = Clock::now();
                require(e().applyDecidedRingBatch(*v, error), "batch apply: " + error);
                getrusage(RUSAGE_THREAD, &ru1);
                bt.apply_sys = (ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) * 1e3 + (ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec) / 1e3;
                bt.apply_ms = msSince(t);
                bt.apply_cpu = cpuMsSince(t);
                bt.rows = e().assets().rowCount() - rows_before;
                bt.batch_bytes = encode(v->batch).size();
                const auto c = e().ringBatchCost(v->batch, bt.height);
                bt.batch_cost = static_cast<std::uint64_t>(c.cost);
                bt.batch_works = c.works;
                bt.batch_generators = c.generators;
                bt.batch_generator_units = c.generator_units;
                bt.batch_reveals = c.reveals;
                bt.batch_cert_kb = c.certificate_chunks;
            }
        }
        // The main block: one range over the gap, then the prime.
        const Miner& m = main_miners_[bt.height < 1000 ? 0 : bt.height % main_miners_.size()];
        const std::uint64_t f = e().chainFrontier().get_ui();
        const std::uint64_t p = primes_[frontierIndex() + 1];
        RangeSubmission r;
        r.network_id = e().policy().network_id;
        r.anchor = e().tip();
        r.start = f + 1;
        r.end = p - 1;
        for (auto x = f + 1; x < p; ++x) r.divisors.emplace_back(static_cast<unsigned long>(smallestFactor(x)));
        r.provider = m.address;
        if (!e().hasKey(m.address)) r.public_key = m.key.public_key;
        r.signature = sign(m, rangeSigningPayload(r));
        PrimeSubmission s;
        s.network_id = e().policy().network_id;
        s.prime = Integer(static_cast<unsigned long>(p));
        s.witness = Integer(static_cast<unsigned long>(primitiveRoot(p)));
        s.provider = m.address;
        if (!e().hasKey(m.address)) s.public_key = m.key.public_key;
        auto t = Clock::now();
        require(e().submitRange(r, error), "range: " + error);
        while (e().decideNextRange()) {}
        bt.range_ms = msSince(t);
        s.anchor = e().tip();
        s.signature = sign(m, primeSigningPayload(s));
        std::optional<Block> block;
        t = Clock::now();
        if (opt_.hooks) {
            const auto t1 = Clock::now();
            const auto contents = e().buildPrimeContents(s, error);
            require(contents.has_value(), "prime contents: " + error);
            bt.prime_build_ms = msSince(t1);
            const auto t2 = Clock::now();
            require(e().checkPrimeValue(s, *contents, error), "prime check: " + error);
            bt.prime_check_ms = msSince(t2);
            const auto t3 = Clock::now();
            block = e().applyDecidedPrime(s, *contents, error);
            bt.prime_apply_ms = msSince(t3);
        } else {
            block = e().closeBlock(s, error);
        }
        bt.main_ms = msSince(t);
        bt.main_cpu = cpuMsSince(t);
        require(block.has_value(), "block: " + error);
        {
            const auto ts = Clock::now();
            (void)e().stateRoot();
            bt.state_root_cpu = cpuMsSince(ts);
        }
        if (!fields_.empty()) afterBlock(*block);
        times_.push_back(bt);
        if (csv_.is_open()) {
            std::uint64_t open = 0;
            for (auto st : stage_) open += st == 3;
            csv_ << bt.height << ',' << open << ',' << e().assets().rowCount() << ',' << bt.works << ',' << bt.works_bytes << ','
                 << bt.batch_bytes << ',' << bt.works_ms << ',' << bt.build_ms << ',' << bt.check_ms << ',' << bt.apply_ms << ','
                 << bt.range_ms << ',' << bt.main_ms << ',' << bt.prime_build_ms << ',' << bt.prime_check_ms << ','
                 << bt.prime_apply_ms << ',' << bt.works_cpu << ',' << bt.build_cpu << ',' << bt.check_cpu << ','
                 << bt.apply_cpu << ',' << bt.main_cpu << ',' << bt.state_root_cpu << ',' << (opt_.hooks ? 3 : 1) << ','
                 << bt.batch_cost << ',' << bt.batch_works << ',' << bt.batch_generators << ',' << bt.batch_generator_units << ','
                 << bt.batch_reveals << ',' << bt.batch_cert_kb << '\n';
        }
        if (e().height() % opt_.report == 0) checkpoint();
    }

    void checkpoint() {
        const Engine& en = e();
        const auto heap0 = heapBytes();
        std::uint64_t ledger_bytes = 0, registry_bytes = 0;
        double ledger_copy_us = 0;
        {
            const auto tl = Clock::now();
            AssetLedger copy = en.assets();  // shares the on-disk row index
            ledger_bytes = heapBytes() - heap0;
            ledger_copy_us = cpuUsSince(tl);
        }
        const auto heap1 = heapBytes();
        {
            RingRegistry copy = en.rings();
            registry_bytes = heapBytes() - heap1;
        }
        auto t = Clock::now();
        Hash256 ext{};
        for (int i = 0; i < 5; ++i) ext = merkleRoot(extensionLeaves(en.rings(), Hash256{}));
        const double ext_us = cpuUsSince(t) / 5;
        t = Clock::now();
        for (int i = 0; i < 5; ++i) ext = en.stateRoot();
        const double state_us = cpuUsSince(t) / 5;
        double copy_us = 0;
        {
            Engine::RingBatchValue bogus;
            bogus.batch.network_id = "-";  // refused at the first check, after the dry run's copy
            std::string ignored;
            t = Clock::now();
            for (int i = 0; i < 5; ++i) (void)en.checkRingBatch(bogus, ignored);
            copy_us = cpuUsSince(t) / 5;
        }
        const auto bytes = en.storeBytes();
        std::uint64_t open = 0;
        for (auto s : stage_) open += s == 3;
        // B3.8: rows not yet recorded, summed over the open rings (each ring has one row per chain prime).
        std::uint64_t behind = 0;
        const std::uint64_t chain_rows = frontierIndex() + 1;
        for (const auto& [number, ring] : en.rings().rings()) {
            const std::uint64_t done = ring.frontier == 0 ? 0
                : static_cast<std::uint64_t>(std::upper_bound(primes_.begin(), primes_.end(), ring.frontier.get_ui()) - primes_.begin());
            behind += chain_rows - done;
        }
        const std::uint64_t rows = en.assets().rowCount();
        std::vector<double> batch, main;
        std::uint64_t window_rows = 0, window_bytes = 0, window_batches = 0;
        const std::size_t from = times_.size() > opt_.report ? times_.size() - opt_.report : 0;
        for (std::size_t i = from; i < times_.size(); ++i) {
            if (times_[i].batch_bytes) {
                batch.push_back(times_[i].build_cpu + times_[i].check_cpu + times_[i].apply_cpu);
                window_rows += times_[i].rows;
                window_bytes += times_[i].batch_bytes;
                ++window_batches;
            }
            main.push_back(times_[i].main_cpu);
        }
        const Stat bs = stats(batch), ms = stats(main);
        const double mib = 1024.0 * 1024.0;
        std::cout << "C\t" << en.height() << '\t' << open << '\t' << rows << '\t' << fmt(statusKiB("VmRSS:") / 1024.0, 1) << '\t'
                  << fmt(statusKiB("VmHWM:") / 1024.0, 1) << '\t' << fmt(heapBytes() / mib, 1) << '\t' << fmt(ledger_bytes / mib, 2) << '\t'
                  << fmt(registry_bytes / 1024.0, 1) << '\t' << en.blocks().size() << '\t' << en.ringBatches().size() << '/' << en.pendingRingWorkCount() << '\t'
                  << fmt(bytes.blocks / 1e6, 2) << '\t' << fmt(bytes.rings / 1e6, 2) << '\t' << fmt(bytes.rows / 1e6, 2) << '\t'
                  << bytes.rows / (RowIndex::kRowsPerChunk * RowIndex::kRecordBytes) << '\t' << en.assets().historyEntries() << '\t'
                  << (rows ? fmt(static_cast<double>(bytes.rings) / rows, 1) : "-") << '\t'
                  << (rows ? fmt(static_cast<double>(bytes.rows) / rows, 1) : "-") << '\t' << fmt(ext_us, 0) << '\t' << fmt(state_us, 0) << '\t' << fmt(copy_us, 0) << '/' << fmt(ledger_copy_us, 0)
                  << '\t' << fmt(bs.median) << '\t' << fmt(bs.p90) << '\t' << fmt(ms.median) << '\t' << fmt(ms.p90) << '\t'
                  << (window_batches ? fmt(static_cast<double>(window_rows) / window_batches, 0) : "-") << '\t'
                  << (window_batches ? fmt(window_bytes / 1024.0 / window_batches, 1) : "-") << "\trows_behind=" << behind
                  << "\tworks_checked_in_full=" << en.fullWorkChecks() << std::endl;
    }

    void lookups() {
        if (e().rings().rings().empty() || opt_.lookups == 0) return;
        const AssetLedger& L = e().assets();
        std::mt19937_64 rng(7);
        std::vector<double> t_row, t_main, t_ring, t_due_miner, t_due_holder, t_holders, t_split;
        std::uint64_t found = 0, positive = 0;
        for (std::uint64_t i = 0; i < opt_.lookups; ++i) {
            const auto& [number, ring] = *std::next(e().rings().rings().begin(), static_cast<long>(rng() % e().rings().rings().size()));
            if (ring.frontier == 0) continue;
            const std::size_t last = static_cast<std::size_t>(std::lower_bound(primes_.begin(), primes_.end(), ring.frontier.get_ui()) - primes_.begin());
            const std::uint64_t q = primes_[rng() % (last + 1)];
            const Integer Q(static_cast<unsigned long>(q));
            auto t = Clock::now();
            const auto row = L.row(number, Q);
            t_row.push_back(cpuUsSince(t));
            if (!row) continue;
            ++found;
            // The holder of q at the end of block h - 1: whoever closed q's block (the bench never moves main primes).
            const std::size_t qi = static_cast<std::size_t>(std::lower_bound(primes_.begin(), primes_.end(), q) - primes_.begin());
            const std::uint64_t qh = qi + 1;  // main block of q
            Address q_owner;
            if (!main_miners_.empty()) q_owner = main_miners_[qh < 1000 ? 0 : qh % main_miners_.size()].address;
            if (reopened_) {  // other keys than the run that built the chain: take q's holder from the ledger
                const auto hs = L.holders(AssetId::main(Q));
                if (!hs.empty()) q_owner = hs.begin()->first;
            }
            t = Clock::now();
            const Amount b = e().balance(q_owner, Q);
            t_main.push_back(cpuUsSince(t));
            positive += b != Amount{};
            if (row->primes.empty()) continue;
            const AssetId x{number, Q, 0};
            t = Clock::now();
            const auto sp = L.split(x);
            t_split.push_back(cpuUsSince(t));
            t = Clock::now();
            const Amount owned = L.owned(x, row->miner);
            t_ring.push_back(cpuUsSince(t));
            positive += owned != Amount{};
            t = Clock::now();
            (void)L.due(x, row->miner);
            t_due_miner.push_back(cpuUsSince(t));
            t = Clock::now();
            (void)L.due(x, q_owner);
            t_due_holder.push_back(cpuUsSince(t));
            if (i % 10 == 0) {
                t = Clock::now();
                (void)L.holders(x);
                t_holders.push_back(cpuUsSince(t));
            }
        }
        auto line = [](const std::string& what, const std::vector<double>& v) {
            const Stat s = stats(v);
            std::cout << "L\t" << what << "\tn=" << v.size() << "\tmedian_us=" << fmt(s.median, 1) << "\tp90_us=" << fmt(s.p90, 1)
                      << "\tp99_us=" << fmt(s.p99, 1) << "\tmax_us=" << fmt(s.max, 1) << "\n";
        };
        std::cout << "# look-ups (warm page cache, CPU time), rows found " << found << ", nonzero results " << positive << "\n";
        line("row(ring,q) via index", t_row);
        line("balance main prime (owner)", t_main);
        line("split (R11 recipe) ring prime", t_split);
        line("owned ring prime (miner, R13)", t_ring);
        line("due ring prime (miner)", t_due_miner);
        line("due ring prime (holder of q)", t_due_holder);
        line("holders(ring prime)", t_holders);
    }

    void summary() {
        // By height bands of a tenth of the run.
        const std::size_t band = std::max<std::size_t>(1, times_.size() / 10);
        std::cout << "B\tfrom\tto\tbatches\tworks_ms(med)\tbuild_ms(med)\tcheck_ms(med)\tapply_ms(med)\tbatch_total(med)\tbatch_total(p90)\t"
                     "range_ms(med)\tmain_ms(med)\tmain_ms(p90)\tmain_ms(mean)\tprime_build(med)\tprime_check(med)\tprime_apply(med)\trows/batch\n";
        for (std::size_t from = 0; from < times_.size(); from += band) {
            std::vector<double> w, b, c, a, tot, rg, m, pb, pc, pa;
            std::uint64_t rows = 0, batches = 0;
            for (std::size_t i = from; i < std::min(times_.size(), from + band); ++i) {
                const auto& x = times_[i];
                if (x.works) w.push_back(x.works_ms);
                if (x.batch_bytes) {
                    b.push_back(x.build_ms); c.push_back(x.check_ms); a.push_back(x.apply_ms);
                    tot.push_back(x.build_ms + x.check_ms + x.apply_ms);
                    rows += x.rows;
                    ++batches;
                }
                rg.push_back(x.range_ms);
                m.push_back(x.main_ms);
                pb.push_back(x.prime_build_ms); pc.push_back(x.prime_check_ms); pa.push_back(x.prime_apply_ms);
            }
            std::cout << "B\t" << times_[from].height << '\t' << times_[std::min(times_.size(), from + band) - 1].height << '\t' << batches
                      << '\t' << fmt(stats(w).median) << '\t' << fmt(stats(b).median) << '\t' << fmt(stats(c).median) << '\t'
                      << fmt(stats(a).median) << '\t' << fmt(stats(tot).median) << '\t' << fmt(stats(tot).p90) << '\t'
                      << fmt(stats(rg).median) << '\t' << fmt(stats(m).median) << '\t' << fmt(stats(m).p90) << '\t' << fmt(stats(m).mean)
                      << '\t' << fmt(stats(pb).median) << '\t' << fmt(stats(pc).median) << '\t' << fmt(stats(pa).median) << '\t'
                      << (batches ? fmt(static_cast<double>(rows) / batches, 0) : "-") << "\n";
        }
        std::cout << "U\tfrom\tto\tworks_cpu(med)\tbuild_cpu(med)\tcheck_cpu(med)\tcheck_cpu(p90)\tapply_cpu(med)\tapply_cpu(p90)\t"
                     "batch_cpu(med)\tbatch_cpu(p90)\tmain_cpu(med)\tmain_cpu(p90)\tmain_cpu(mean)\tapply_sys(mean)\t"
                     "state_root_cpu(med)\tmain_wo_sr(med)\tnode_total(med)\tnode_total_wo_sr(med)\tnode_total_wo_sr(mean)\n";
        for (std::size_t from = 0; from < times_.size(); from += band) {
            std::vector<double> w, b, c, a, tot, m, sy, sr, mw, nt, ntw;
            const double calls = opt_.hooks ? 3 : 1;
            for (std::size_t i = from; i < std::min(times_.size(), from + band); ++i) {
                const auto& x = times_[i];
                // Per block, everything this node spends: works received, the ring batch (build, check,
                // apply) and the main block; and the same without the main block's state_root calls.
                const double total = x.works_cpu + x.build_cpu + x.check_cpu + x.apply_cpu + x.main_cpu;
                sr.push_back(x.state_root_cpu);
                mw.push_back(x.main_cpu - calls * x.state_root_cpu);
                nt.push_back(total);
                ntw.push_back(total - calls * x.state_root_cpu);
                if (x.works) w.push_back(x.works_cpu);
                if (x.batch_bytes) {
                    b.push_back(x.build_cpu); c.push_back(x.check_cpu); a.push_back(x.apply_cpu);
                    tot.push_back(x.build_cpu + x.check_cpu + x.apply_cpu);
                    sy.push_back(x.apply_sys);
                }
                m.push_back(x.main_cpu);
            }
            std::cout << "U\t" << times_[from].height << '\t' << times_[std::min(times_.size(), from + band) - 1].height << '\t'
                      << fmt(stats(w).median) << '\t' << fmt(stats(b).median) << '\t' << fmt(stats(c).median) << '\t' << fmt(stats(c).p90)
                      << '\t' << fmt(stats(a).median) << '\t' << fmt(stats(a).p90) << '\t' << fmt(stats(tot).median) << '\t'
                      << fmt(stats(tot).p90) << '\t' << fmt(stats(m).median) << '\t' << fmt(stats(m).p90) << '\t' << fmt(stats(m).mean) << '\t' << fmt(stats(sy).mean)
                      << '\t' << fmt(stats(sr).median, 3) << '\t' << fmt(stats(mw).median, 3) << '\t' << fmt(stats(nt).median, 3) << '\t'
                      << fmt(stats(ntw).median, 3) << '\t' << fmt(stats(ntw).mean, 3) << "\n";
        }
        if (generators_)
            std::cout << "# generators recorded: " << generators_ << ", mean coefficient bytes per generator "
                      << fmt(static_cast<double>(generator_bytes_) / generators_, 2) << "\n";
    }

    void restart() {
        const Hash256 tip = e().tip(), root = e().stateRoot();
        const std::uint64_t h = e().height();
        engine_.reset();
        malloc_trim(0);
        const auto rss0 = statusKiB("VmRSS:");
        resetPeak();
        std::string error;
        for (int i = 0; i < 2; ++i) {
            auto t = Clock::now();
            engine_ = Engine::open(opt_.dir, policy_, genesis_, error);
            const double ms = msSince(t);
            require(engine_.has_value(), "reopen: " + error);
            require(e().tip() == tip && e().stateRoot() == root && e().height() == h, "reopened engine differs");
            std::cout << "R\trestart (snapshot + tail)\trun " << i + 1 << '\t' << fmt(ms, 0) << " ms\tRSS before " << rss0 / 1024
                      << " MiB\tpeak " << statusKiB("VmHWM:") / 1024 << " MiB\tRSS after " << statusKiB("VmRSS:") / 1024 << " MiB\n";
            if (i == 0) { engine_.reset(); malloc_trim(0); }
        }
    }

    void replay() {
        Hash256 tip{}, root{};
        std::uint64_t h = 0;
        if (engine_) { tip = e().tip(); root = e().stateRoot(); h = e().height(); }
        engine_.reset();
        malloc_trim(0);
        const std::string dir2 = opt_.dir + "-replay";
        fs::remove_all(dir2);
        fs::create_directories(dir2);
        for (const char* f : {"blocks.dat", "rings.dat", "rings.idx"})
            if (fs::exists(fs::path(opt_.dir) / f)) fs::copy_file(fs::path(opt_.dir) / f, fs::path(dir2) / f);
        resetPeak();
        std::string error;
        auto t = Clock::now();
        auto r = Engine::open(dir2, policy_, genesis_, error);
        const double ms = msSince(t);
        require(r.has_value(), "replay from the two files: " + error);
        require(h == 0 || (r->tip() == tip && r->stateRoot() == root), "replayed engine differs");
        std::cout << "P\treplay from blocks.dat + rings.dat (no snapshot, row index rebuilt)\t" << fmt(ms / 1000, 1) << " s\tpeak "
                  << statusKiB("VmHWM:") / 1024 << " MiB\trows " << r->assets().rowCount() << "\n";
        r.reset();
        fs::remove_all(dir2);
    }
};

}  // namespace

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            require(i + 1 < argc, "missing value for " + a);
            return argv[++i];
        };
        if (a == "--vectors") o.vectors = next();
        else if (a == "--dir") o.dir = next();
        else if (a == "--csv") o.csv = next();
        else if (a == "--height") o.height = std::stoull(next());
        else if (a == "--rings") o.rings = std::stoull(next());
        else if (a == "--report") o.report = std::stoull(next());
        else if (a == "--miners") o.miners = std::stoull(next());
        else if (a == "--lookups") o.lookups = std::stoull(next());
        else if (a == "--open-from") o.open_from = std::stoull(next());
        else if (a == "--max-unit-digits") o.max_unit_digits = std::stoul(next());
        else if (a == "--hooks") o.hooks = true;
        else if (a == "--reopen") o.reopen = true;
        else if (a == "--min-segments") o.min_segments = std::stoull(next());
        else if (a == "--param") {
            const std::string kv = next();
            const auto eq = kv.find('=');
            require(eq != std::string::npos, "--param ID=VALUE");
            o.params[static_cast<std::uint32_t>(std::stoul(kv.substr(0, eq)))] = std::stoull(kv.substr(eq + 1));
        }
        else if (a == "--memory") { o.memory = true; o.restart = false; o.replay = false; }
        else if (a == "--no-restart") o.restart = false;
        else if (a == "--no-replay") o.replay = false;
        else { std::cerr << "unknown argument " << a << "\n"; return 2; }
    }
    if (o.dir.empty() || (o.rings && o.vectors.empty())) {
        std::cerr << "usage: primechain-next-ring-bench --vectors FILE --dir DIR --height H --rings N [options]\n";
        return 2;
    }
    try {
        Bench(o).run();
    } catch (const std::exception& ex) {
        std::cerr << "FAILED: " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
