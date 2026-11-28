// B3.7 measurement: n = 3 validators on the simulated network of the consensus tests (the Harness of
// next/tests/consensus_tests.cpp, included here unchanged), with and without many quadratic rings.
// Ring traffic (commits, reveals, RING_WORK) comes from this file, with the bench's generator
// search (quadratic_fields.hpp), so rings of any certificate in quadratic_vectors_v2.txt can be
// mined; the Harness's own ring traffic (two imaginary rings) is off.
// Not a test: no ctest entry, built only on request (target primechain-next-consensus-bench).
//
// Usage: primechain-next-consensus-bench --height H --rings N [--vectors FILE] [--mldsa] [--resend K]
//   --mldsa      ML-DSA consensus signatures (default: the harness's fast mock; submissions are
//                always ML-DSA, verified by every engine)
//   --resend K   re-send a queued RING_WORK every K miner ticks until it is recorded (default 10)
#define main consensus_tests_main
#include "../tests/consensus_tests.cpp"
#undef main
#include "quadratic_fields.hpp"

#include <malloc.h>

#include <sstream>

namespace {

std::string fmt2(double x) {
    std::ostringstream o;
    o.setf(std::ios::fixed);
    o.precision(2);
    o << x;
    return o.str();
}

std::uint64_t vmKiB(const char* field) {
    std::ifstream status("/proc/self/status");
    std::string key;
    std::uint64_t value = 0;
    while (status >> key) {
        if (key == field) { status >> value; return value; }
        status.ignore(1 << 10, '\n');
    }
    return 0;
}

struct RingTraffic {
    std::vector<bench::Field> fields;
    std::vector<int> stage;            // 0 to commit, 1 committed, 2 revealed, 3 open
    std::vector<RingCommit> commits;
    std::vector<RingReveal> reveals;
    std::vector<std::uint64_t> next_row;  // per field: index in primes of the next unsubmitted row
    struct Sent { std::size_t field; RingWork work; Integer last; std::uint64_t tick; };
    std::vector<Sent> sent;
    std::vector<std::uint64_t> primes;
    std::uint64_t ticks{0}, resend{10}, messages{0}, works{0};
    double gen_ms{0};

    static Bytes salt(std::size_t k) {
        Bytes s(kRingSaltBytes, 0x6b);
        s[0] = static_cast<std::uint8_t>(k);
        s[1] = static_cast<std::uint8_t>(k >> 8);
        return s;
    }

    void send(Harness& net, const Message& m) {
        ++messages;
        for (std::uint32_t to = 0; to < net.nodes.size(); ++to) net.send(kMinerId, to, m);
    }

    void tick(Harness& net) {
        ++ticks;
        const Node* ref = net.reference();
        if (!ref) return;
        const Engine& e = ref->engine();
        if (e.height() < 30) return;
        const std::uint64_t kappa = static_cast<std::uint64_t>(e.parameter(Param::RingsPerEpoch));
        // Commits: one wave of at most kappa (the engine counts openings per epoch).
        if (std::count(stage.begin(), stage.end(), 1) + std::count(stage.begin(), stage.end(), 2) == 0) {
            const std::uint64_t epoch = static_cast<std::uint64_t>(e.parameter(Param::EpochLength));
            const std::uint64_t h = e.height() + 1;
            const std::uint64_t opened = e.rings().openedSince((h - 1) / epoch * epoch + 1);
            std::uint64_t room = opened < kappa ? kappa - opened : 0;
            const Amount need = *Amount::fromRaw(e.parameter(Param::RingDeposit)).add(Amount::fromRaw(e.parameter(Param::MinFee)));
            std::map<std::uint64_t, Amount> left;
            for (std::uint64_t p : primes) {
                if (p > e.chainFrontier().get_ui()) break;
                const Amount b = e.balance(net.miner.address, Integer(static_cast<unsigned long>(p)));
                if (!(b < need)) left[p] = b;
            }
            std::uint64_t nonce = e.nonce(net.miner.address);
            for (std::size_t k = 0; k < fields.size() && room > 0; ++k) {
                if (stage[k] != 0) continue;
                std::uint64_t asset = 0;
                for (auto& [p, b] : left)
                    if (!(b < need)) { asset = p; b = *b.sub(need); break; }
                if (asset == 0) break;
                RingCommit& c = commits[k];
                c.network_id = e.policy().network_id;
                c.discoverer = net.miner.address;
                c.commitment = ringCommitment(c.network_id, net.miner.address, salt(k), certificateHash(1, 1, fields[k].certificate));
                c.deposit_asset = Integer(static_cast<unsigned long>(asset));
                c.deposit = Amount::fromRaw(e.parameter(Param::RingDeposit));
                c.nonce = ++nonce;
                c.signature = sign(net.miner, ringCommitSigningPayload(c));
                stage[k] = 1;
                --room;
            }
        }
        for (std::size_t k = 0; k < fields.size(); ++k) {
            if (e.rings().byId(fields[k].id)) stage[k] = 3;
            if (stage[k] == 1) {
                for (const auto& [key, c] : e.rings().commits())
                    if (c.commitment == commits[k].commitment) {
                        reveals[k].commit_height = key.first;
                        reveals[k].commit_index = key.second;
                        reveals[k].salt = salt(k);
                        reveals[k].certificate = fields[k].certificate;
                        stage[k] = 2;
                    }
                if (stage[k] == 1) send(net, commits[k]);
            }
            if (stage[k] == 2) {
                const OpenCommit* c = e.rings().commit(reveals[k].commit_height, reveals[k].commit_index);
                if (c && !c->revealed) send(net, reveals[k]);
            }
        }
        // Works: new complete segments below the frontier, one work per ring; re-sent while queued.
        const std::uint64_t paid_limit = static_cast<std::uint64_t>(e.parameter(Param::SegmentPaidRows));
        const std::uint64_t inert_limit = static_cast<std::uint64_t>(e.parameter(Param::SegmentInertRows));
        const std::uint64_t per_sig = static_cast<std::uint64_t>(e.parameter(Param::SegmentsPerSignature));
        const std::size_t last = static_cast<std::size_t>(
            std::upper_bound(primes.begin(), primes.end(), e.chainFrontier().get_ui()) - primes.begin()) - 1;
        for (std::size_t k = 0; k < fields.size(); ++k) {
            if (stage[k] != 3) continue;
            const RingEntry* ring = e.rings().byId(fields[k].id);
            if (ring->paused) continue;
            const bench::Field& f = fields[k];
            RingWork w;
            w.network_id = e.policy().network_id;
            w.ring_id = f.id;
            w.miner = net.miner.address;
            std::size_t at = next_row[k];
            const auto t = std::chrono::steady_clock::now();
            Integer last_row;
            while (w.segments.size() < per_sig && w.segments.size() < 8) {
                std::uint64_t paid = 0;
                std::size_t end = 0;
                for (std::size_t j = at; j <= last; ++j) {
                    const int kr = mpz_kronecker_ui(f.D.get_mpz_t(), primes[j]);
                    if (kr != -1) { if (++paid == paid_limit) { end = j + 1; break; } }
                    else if (paid > 0 || j + 1 - at == inert_limit) { end = j + 1; break; }
                }
                if (end == 0) break;
                Segment s;
                s.ring_id = f.id;
                s.start = Integer(static_cast<unsigned long>(primes[at]));
                for (std::size_t j = at; j < end; ++j) {
                    const RowType rt = rowType(f.D, Integer(static_cast<unsigned long>(primes[j])));
                    s.rows.push_back(rt);
                    if (rt != RowType::Inert) s.generators.push_back(bench::generatorFor(f, primes[j]));
                }
                w.segments.push_back(std::move(s));
                last_row = Integer(static_cast<unsigned long>(primes[end - 1]));
                at = end;
            }
            gen_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count();
            if (w.segments.empty()) continue;
            w.start = w.segments.front().start;
            w.signature = sign(net.miner, ringWorkSigningPayload(w));
            next_row[k] = at;
            ++works;
            send(net, w);
            sent.push_back({k, std::move(w), last_row, ticks});
        }
        std::erase_if(sent, [&](const Sent& s) {
            const RingEntry* ring = e.rings().byId(fields[s.field].id);
            return ring && ring->frontier >= s.last;
        });
        for (auto& s : sent)
            if (ticks - s.tick >= resend) {
                s.tick = ticks;
                send(net, s.work);
            }
    }
};

int benchMain(int argc, char** argv) {
    std::uint64_t height = 300, rings = 0, resend = 10;
    std::size_t max_digits = 12;
    std::string vectors;
    bool use_mldsa = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            require(i + 1 < argc, "missing value for " + a);
            return argv[++i];
        };
        if (a == "--height") height = std::stoull(next());
        else if (a == "--rings") rings = std::stoull(next());
        else if (a == "--vectors") vectors = next();
        else if (a == "--resend") resend = std::stoull(next());
        else if (a == "--max-unit-digits") max_digits = std::stoul(next());
        else if (a == "--mldsa") use_mldsa = true;
        else throw std::runtime_error("unknown argument " + a);
    }
    const auto start = std::chrono::steady_clock::now();
    Options o;
    o.mldsa = use_mldsa;
    o.rings = false;  // ring traffic from RingTraffic below
    o.persistent = true;  // engines on their files (rows on disk), as a node runs
    Harness net(o);
    net.dmin = 2;
    net.dmax = 40;
    RingTraffic traffic;
    traffic.resend = resend;
    if (rings) {
        auto all = bench::loadFields(vectors, max_digits);
        require(all.size() >= rings, "not enough certificates");
        all.resize(rings);
        for (auto& f : all) bench::buildTable(f);
        traffic.fields = std::move(all);
        traffic.stage.assign(rings, 0);
        traffic.commits.assign(rings, {});
        traffic.reveals.assign(rings, {});
        traffic.next_row.assign(rings, 0);
        const double n = static_cast<double>(height + 10);
        traffic.primes = bench::sieve(static_cast<std::uint64_t>(n * (std::log(n) + std::log(std::log(n + 3)) + 2)) + 100);
    }
    std::uint64_t next_tick = 0, report = 0;
    double wall_report = 0;
    std::cout << "# consensus bench: n=3, height " << height << ", rings " << rings << ", consensus signatures "
              << (use_mldsa ? "ML-DSA" : "mock") << "\n";
    const bool ok = net.runUntil(
        [&] {
            if (rings && net.now >= next_tick) {
                next_tick = net.now + net.period;
                traffic.tick(net);
            }
            const std::uint64_t h = net.minHeight();
            if (h >= report + 100) {
                report = h - h % 100;
                const double wall = seconds(start);
                const Engine& e = net.nodes[0]->engine();
                std::cout << "H\t" << h << "\twall_s=" << fmt2(wall) << "\twall_s/100blocks=" << fmt2(wall - wall_report)
                          << "\tlogical_s=" << net.now / 1000 << "\trings=" << e.rings().rings().size()
                          << "\trows=" << e.assets().rowCount() << "\tRSS_MiB=" << vmKiB("VmRSS:") / 1024
                          << "\tHWM_MiB=" << vmKiB("VmHWM:") / 1024 << std::endl;
                wall_report = wall;
            }
            return net.reached(height);
        },
        10'000'000'000ull);
    require(ok, "height reached");
    net.requireConsistent("consensus bench");
    std::size_t ring_decisions = 0, decisions = 0;
    for (const auto& [id, d] : net.nodes[0]->decisions()) {
        ++decisions;
        ring_decisions += d.value.kind == Value::Kind::RingBatch;
    }
    const Engine& e = net.nodes[0]->engine();
    std::uint64_t batch_bytes = 0;
    for (const auto& b : e.ringBatches()) batch_bytes += encode(b).size();
    const double wall = seconds(start);
    std::cout << "S\theight=" << e.height() << "\trings=" << e.rings().rings().size() << "\trows=" << e.assets().rowCount()
              << "\tring_batches=" << e.ringBatches().size() << "\tbatch_bytes=" << batch_bytes
              << "\tdecisions_held=" << decisions << "\tring_decisions_held=" << ring_decisions << "\tevents=" << net.events
              << "\tlogical_s=" << net.now / 1000 << "\twall_s=" << fmt2(wall) << "\twall_ms_per_block=" << fmt2(1000 * wall / e.height())
              << "\tring_messages=" << traffic.messages << "\tworks=" << traffic.works << "\tminer_gen_s=" << fmt2(traffic.gen_ms / 1000)
              << "\tpeak_MiB=" << vmKiB("VmHWM:") / 1024 << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        return benchMain(argc, argv);
    } catch (const std::exception& ex) {
        std::cerr << "FAILED: " << ex.what() << "\n";
        return 1;
    }
}
