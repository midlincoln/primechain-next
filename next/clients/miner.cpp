// A3.2 N3: primechain-next-miner, the reference miner (rule 3). It links only the shared library
// (formats, checks, signatures) and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Main-chain mining only, for small numbers (trial division, mining.hpp): it asks a validator for its
// STATUS (tip and frontiers), builds the next range of composites or the closing prime, signs it with
// its key, submits it on the public port and reads the SUBMISSION_RESULT. Ring mining (RING_WORK) is
// not in it yet.
#include "client.hpp"
#include "pari_finder.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/mining.hpp"
#include "primechain_next/parameters.hpp"
#include "primechain_next/rings.hpp"
#include "primechain_next/rings_cubic.hpp"
#include "../bench/quadratic_fields.hpp"

#include <poll.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <algorithm>
#include <thread>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void onSignal(int) { g_stop = 1; }

int usage() {
    std::cerr << "usage: primechain-next-miner <command> [options]\n"
                 "  keygen --key FILE                     a new ML-DSA key (mode 0600)\n"
                 "  address --key FILE                    the address of a key\n"
                 "  status --network ID --connect HOST:PORT\n"
                 "  curve-check [--bits B (176)] [--items N (4 a core)] [--cores N (all)] [--gp PROGRAM]\n"
                 "                                        is this machine ready for curve work, and how fast is it\n"
                 "  mine --network ID --key FILE --connect HOST:PORT [--connect HOST:PORT ...]\n"
                 "       [--bind ADDR] [--chunk N (1,000)] [--period-ms MS (200)] [--seconds S] [--height H]\n"
                 "       [--passphrase-file FILE]       for a locked key file (else PRIMECHAIN_NEXT_WALLET_PASSPHRASE)\n"
                 "       [--cores N (all)]              cores for the curve work\n"
                 "       [--gp PROGRAM (gp)]            PARI, for curve work above 62 bits: sudo apt install pari-gp pari-seadata\n"
                 "       [--curve-finder CMD]           another finder instead (docs/curve-work.md)\n"
                 "                                        mine ranges and primes, submitting on the public port\n"
                 "  pipeline-mine --network ID --key FILE --connect HOST:PORT [--connect HOST:PORT ...]\n"
                 "       [--chunk N (1,000)] [--status-ms MS (60)] [--seconds S] [--passphrase-file FILE]\n"
                 "       [--cores N (all)] [--gp PROGRAM] [--curve-finder CMD]\n"
                 "                                        as mine, but polls every validator at once, sends the range\n"
                 "                                        first, and drops the prime it works on when another closes\n"
                 "                                        the block\n"
                 "  ring-mine --network ID --key FILE --connect HOST:PORT --query PATH [--vectors FILE]\n"
                 "       [--cubic FILE] [--rings N,M,...] [--period-ms MS (3,000)] [--seconds S] [--passphrase-file FILE]\n"
                 "                                        mine the open rings (T4): rows up to the chain frontier,\n"
                 "                                        quadratic certificates and units from the vectors file,\n"
                 "                                        cubic certificates from --cubic (one in hex per line)\n";
    return 64;
}

struct Args {
    std::map<std::string, std::string> options;
    std::vector<std::string> connect;
};
bool parse(int argc, char** argv, Args& a) {
    for (int i = 2; i < argc; ++i) {
        const std::string k = argv[i];
        if (k.rfind("--", 0) != 0 || i + 1 >= argc) return false;
        if (k == "--connect") a.connect.push_back(argv[++i]);
        else a.options[k.substr(2)] = argv[++i];
    }
    return true;
}

std::uint64_t number(const Args& a, const std::string& key, std::uint64_t fallback) {
    const auto it = a.options.find(key);
    return it == a.options.end() ? fallback : std::strtoull(it->second.c_str(), nullptr, 10);
}

// Curve work on --cores cores, by default all of them: the built-in finder for fields of at most 62 bits,
// PARI above that (--gp names its program), or the command in --curve-finder, which cannot be told to stop.
unsigned coresFor(const Args& a) {
    const std::uint64_t n = number(a, "cores", std::max(1u, std::thread::hardware_concurrency()));
    return static_cast<unsigned>(std::clamp<std::uint64_t>(n, 1, 256));
}
void sayCurveWork(const Args& a);
mining::CurveFinder curveFinder(const Args& a, const std::atomic<bool>* stop = nullptr) {
    const auto it = a.options.find("curve-finder");
    if (it != a.options.end()) return mining::externalCurveFinder(it->second);
    const auto gp = a.options.find("gp");
    return [small = mining::smallCurveFinder(coresFor(a), stop),
            pari = clients::pariCurveFinder(coresFor(a), stop, gp == a.options.end() ? "gp" : gp->second)](
               const curvework::Seed& field_seed, const curvework::Seed& curve_seed, const Integer& q, unsigned bits,
               std::uint32_t count, std::vector<curvework::Item>& out, std::string& error) {
        return (bits <= curvework::kSmallFinderBits ? small : pari)(field_seed, curve_seed, q, bits, count, out, error);
    };
}

void sleepMs(std::uint64_t ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

int keygen(const std::string& path) {
    std::string error;
    const auto key = newKey(error);
    if (!key || !writeKeyFile(path, *key, error)) {
        std::cerr << "keygen: " << error << "\n";
        return 1;
    }
    std::cout << "address: " << addressOfKey(key->public_key) << "\n";
    return 0;
}

int mine(const Args& a) {
    const std::string network = a.options.count("network") ? a.options.at("network") : "";
    const std::string key_path = a.options.count("key") ? a.options.at("key") : "";
    const std::string bind = a.options.count("bind") ? a.options.at("bind") : "";
    if (network.empty() || key_path.empty() || a.connect.empty()) return usage();
    std::string error;
    KeyPair key;
    // T1b: a locked key file takes its passphrase from --passphrase-file or the environment.
    const std::string pass_file = a.options.count("passphrase-file") ? a.options.at("passphrase-file") : "";
    if (!loadKey(key_path, pass_file, key, error, true)) { std::cerr << "mine: " << error << "\n"; return 1; }
    std::vector<Endpoint> endpoints;
    for (const auto& c : a.connect) {
        Endpoint e;
        if (!parseEndpoint(c, e, error)) { std::cerr << "mine: " << error << "\n"; return 1; }
        endpoints.push_back(e);
    }
    const std::uint64_t chunk = number(a, "chunk", 1000), period = number(a, "period-ms", 200);
    const mining::CurveFinder finder = curveFinder(a);
    const std::uint64_t until_height = number(a, "height", 0);
    const double deadline = a.options.count("seconds") ? seconds() + static_cast<double>(number(a, "seconds", 0)) : 0;
    const Address address = addressOfKey(key.public_key);
    std::cout << "miner " << address << " network " << network << std::endl;
    sayCurveWork(a);

    Connection conn(network);
    std::size_t at = 0;
    std::map<std::string, std::uint64_t> counts;
    std::pair<Hash256, std::string> last{};  // (tip, accepted frontier) of the last submission
    double last_at = 0;                       // when it was accepted
    std::uint64_t height = 0;
    while (!g_stop && (deadline == 0 || seconds() < deadline)) {
        if (!conn.connected()) {
            const Endpoint& e = endpoints[at % endpoints.size()];
            if (!conn.open(e, bind, 5, error)) {
                std::cout << "connect " << e.text() << ": " << error << std::endl;
                ++at;  // the next validator
                sleepMs(250);
                continue;
            }
            std::cout << "connected " << e.text() << std::endl;
            last = {};  // this validator may not have the last submission (the one that took it may be down)
        }
        const auto status = conn.status(5, error);
        if (!status) {
            std::cout << "status: " << error << std::endl;
            conn.close();
            ++at;
            sleepMs(250);
            continue;
        }
        height = status->height;
        if (until_height && height >= until_height) break;
        const std::pair<Hash256, std::string> view_key{status->tip, status->accepted_frontier.get_str()};
        // Nothing new decided since the last submission: wait, but not forever. A validator that restarts
        // loses its pool of submissions, so after a minute without a decision the work is sent again
        // (testnet 3, 2026-12-13: all three restarted and no miner resubmitted, so no block was proposed).
        if (view_key == last && seconds() - last_at < 60) {
            sleepMs(period);
            continue;
        }
        const mining::ChainView view{network, status->tip, status->chain_frontier, status->accepted_frontier,
                                     status->curve_bits, status->curve_items};
        const auto work = mining::nextWork(view, key.public_key, key.secret_key, chunk, error, finder);
        if (!work) { std::cerr << "mine: " << error << "\n"; return 1; }
        const bool prime = std::holds_alternative<PrimeSubmission>(*work);
        const wire::Message m = std::visit([](const auto& x) { return wire::Message(x); }, *work);
        const std::string what = prime ? "prime " + std::get<PrimeSubmission>(*work).prime.get_str()
                                       : "range " + std::get<RangeSubmission>(*work).start.get_str() + "-" +
                                             std::get<RangeSubmission>(*work).end.get_str();
        const double sent = seconds();
        const auto result = conn.submit(m, 10, error);
        const double took_ms = (seconds() - sent) * 1000;
        if (!result) {
            std::cout << "submit " << what << ": " << error << std::endl;
            conn.close();
            continue;
        }
        ++counts[std::string(prime ? "prime_" : "range_") + resultName(result->code)];
        std::cout << "submitted " << what << " at height " << height << ": " << resultName(result->code)
                  << (result->reason.empty() ? "" : " (" + result->reason + ")") << " in " << static_cast<long>(took_ms) << " ms"
                  << std::endl;
        if (result->code == wire::ResultCode::Accepted) {
            last = view_key;
            last_at = seconds();
        }
        sleepMs(result->code == wire::ResultCode::Busy ? 1000 : period);
    }
    std::cout << "summary: height " << height;
    for (const auto& [k, v] : counts) std::cout << " " << k << "=" << v;
    std::cout << std::endl;
    return 0;
}


// T4: ring mining. For each open ring whose certificate is in the vectors file, the rows after the ring's
// last mined prime, up to the chain frontier, in segments (R7) with the generators of the paid rows (R10),
// signed in one RING_WORK. A work in flight is not sent again until the ring advances or a minute passes.
std::uint64_t paramStart(Param id) { return static_cast<std::uint64_t>(findParam(static_cast<std::uint32_t>(id))->start); }

// One cubic ring: as for quadratic rings, with rows from cubicMineRow and a version 2 work.
bool mineCubicRing(const CubicCertificate& cert, const query::RingInfo& r, const std::vector<std::uint64_t>& primes, std::uint64_t F,
                   const std::string& network, const Address& address, const KeyPair& key, std::uint64_t paid_limit,
                   std::uint64_t inert_limit, std::uint64_t per_sig, std::size_t max_bytes, Connection& conn,
                   std::map<std::string, std::uint64_t>& counts, std::map<std::uint64_t, std::pair<std::string, double>>& in_flight,
                   std::string& error) {
    std::size_t at = r.frontier == 0 ? 0 : static_cast<std::size_t>(std::upper_bound(primes.begin(), primes.end(), r.frontier.get_ui()) - primes.begin());
    const std::size_t last = static_cast<std::size_t>(std::lower_bound(primes.begin(), primes.end(), F) - primes.begin());
    RingWork w;
    w.version = kRingRecordsCubic;
    w.network_id = network;
    w.ring_id = r.ring_id;
    w.miner = address;
    w.public_key = key.public_key;
    while (w.segments.size() < per_sig && at <= last && at < primes.size()) {
        Segment s;
        s.ring_id = r.ring_id;
        s.start = Integer(static_cast<unsigned long>(primes[at]));
        std::uint64_t paid = 0;
        std::size_t k = at;
        bool complete = false;
        for (; k <= last && k < primes.size(); ++k) {  // R7
            CubicRowType t;
            std::vector<CubicElement> rec;
            if (!cubicMineRow(cert, Integer(static_cast<unsigned long>(primes[k])), t, rec, error)) return false;
            s.cubic_rows.push_back(t);
            for (auto& g : rec) s.cubic_generators.push_back(std::move(g));
            if (t != CubicRowType::Inert) {
                if (++paid == paid_limit) { complete = true; break; }
            } else if (paid > 0 || k + 1 - at == inert_limit) {
                complete = true;
                break;
            }
        }
        if (!complete) break;
        w.segments.push_back(std::move(s));
        if (encode(w).size() + 8000 > max_bytes) {  // room for the signature and key
            w.segments.pop_back();
            break;
        }
        at = k + 1;
    }
    if (w.segments.empty()) return true;
    w.start = w.segments.front().start;
    auto sig = signWithKey(key.secret_key, ringWorkSigningPayload(w), error);
    if (!sig) return false;
    w.signature = *sig;
    const auto result = conn.submit(wire::Message(w), 10, error);
    if (!result) { conn.close(); return false; }
    ++counts[std::string("work_") + resultName(result->code)];
    std::cout << "ring " << r.number << " (cubic): " << w.segments.size() << " segment(s) from " << w.start.get_str() << ": "
              << resultName(result->code) << (result->reason.empty() ? "" : " (" + result->reason + ")") << std::endl;
    if (result->code == wire::ResultCode::Accepted) in_flight[r.number] = {r.frontier.get_str(), seconds()};
    return true;
}

int ringMine(const Args& a) {
    const std::string network = a.options.count("network") ? a.options.at("network") : "";
    const std::string key_path = a.options.count("key") ? a.options.at("key") : "";
    const std::string query_path = a.options.count("query") ? a.options.at("query") : "";
    const std::string vectors = a.options.count("vectors") ? a.options.at("vectors") : "";
    const std::string cubic_path = a.options.count("cubic") ? a.options.at("cubic") : "";
    if (network.empty() || key_path.empty() || a.connect.empty() || query_path.empty() || (vectors.empty() && cubic_path.empty()))
        return usage();
    std::string error;
    KeyPair key;
    const std::string pass_file = a.options.count("passphrase-file") ? a.options.at("passphrase-file") : "";
    if (!loadKey(key_path, pass_file, key, error, true)) { std::cerr << "ring-mine: " << error << "\n"; return 1; }
    std::set<std::uint64_t> only;
    if (a.options.count("rings")) {
        std::stringstream in(a.options.at("rings"));
        for (std::string x; std::getline(in, x, ',');) only.insert(std::stoull(x));
    }
    std::map<Hash256, bench::Field> fields;  // by ring ID
    if (!vectors.empty())
        for (auto& f : bench::loadFields(vectors, 1u << 20)) fields.emplace(f.id, std::move(f));
    std::map<Hash256, CubicCertificate> cubics;  // by ring ID
    if (!cubic_path.empty()) {
        std::ifstream in(cubic_path);
        if (!in) { std::cerr << "ring-mine: cannot read " << cubic_path << "\n"; return 1; }
        const CertificateLimits big{64u << 20, 1u << 20, 8};
        for (std::string line; std::getline(in, line);) {
            if (line.empty() || line[0] == '#') continue;
            Bytes raw;
            CubicCertificate c;
            if (!unhex(line, raw) || !decode(raw, c, big, error)) { std::cerr << "ring-mine: bad cubic certificate: " << error << "\n"; return 1; }
            cubics.emplace(cubicRingId(c.form), std::move(c));
        }
    }
    std::set<Hash256> tabled;
    const std::uint64_t period = number(a, "period-ms", 3000);
    const double deadline = a.options.count("seconds") ? seconds() + static_cast<double>(number(a, "seconds", 0)) : 0;
    const std::uint64_t paid_limit = paramStart(Param::SegmentPaidRows), inert_limit = paramStart(Param::SegmentInertRows);
    const std::uint64_t per_sig = paramStart(Param::SegmentsPerSignature);
    const std::size_t max_bytes = static_cast<std::size_t>(paramStart(Param::MiningMessageBytes));
    const Address address = addressOfKey(key.public_key);
    std::cout << "ring miner " << address << " network " << network << ", " << fields.size() << " quadratic and "
              << cubics.size() << " cubic certificates" << std::endl;
    Endpoint endpoint;
    if (!parseEndpoint(a.connect[0], endpoint, error)) { std::cerr << "ring-mine: " << error << "\n"; return 1; }
    Connection conn(network);
    std::vector<std::uint64_t> primes;  // main-chain primes in order: every prime up to the frontier
    std::map<std::uint64_t, std::pair<std::string, double>> in_flight;  // ring -> (frontier when sent, time)
    std::map<std::string, std::uint64_t> counts;
    while (!g_stop && (deadline == 0 || seconds() < deadline)) {
        if (!conn.connected() && !conn.open(endpoint, "", 5, error)) {
            std::cout << "connect: " << error << std::endl;
            sleepMs(1000);
            continue;
        }
        const auto status = conn.status(5, error);
        if (!status) { std::cout << "status: " << error << std::endl; conn.close(); sleepMs(1000); continue; }
        const std::uint64_t F = status->chain_frontier.get_ui();
        if (primes.empty() || primes.back() < F) primes = bench::sieve(F + 1);
        bool refused = false;
        query::RingsRequest q;
        const auto ans = ask(query_path, network, q, error, refused);
        const auto* rings = ans ? std::get_if<query::RingsAnswer>(&*ans) : nullptr;
        if (!rings) { std::cout << "rings: " << error << std::endl; sleepMs(period); continue; }
        for (const auto& r : rings->rings) {
            if ((!only.empty() && !only.count(r.number)) || r.paused) continue;
            if (const auto cit = cubics.find(r.ring_id); cit != cubics.end()) {
                const std::string mined = r.frontier.get_str();
                if (const auto it = in_flight.find(r.number); it != in_flight.end() && it->second.first == mined && seconds() - it->second.second < 60)
                    continue;
                if (!mineCubicRing(cit->second, r, primes, F, network, address, key, paid_limit, inert_limit, per_sig, max_bytes,
                                   conn, counts, in_flight, error)) {
                    std::cerr << "ring-mine: " << error << "\n";
                    if (!conn.connected()) break;
                }
                continue;
            }
            auto fit = fields.find(r.ring_id);
            if (fit == fields.end()) continue;
            bench::Field& f = fit->second;
            if (f.d > 0 && !tabled.count(f.id)) {
                bench::buildTable(f);
                tabled.insert(f.id);
            }
            const std::string mined = r.frontier.get_str();
            if (const auto it = in_flight.find(r.number); it != in_flight.end() && it->second.first == mined && seconds() - it->second.second < 60)
                continue;
            std::size_t at = r.frontier == 0 ? 0 : static_cast<std::size_t>(std::upper_bound(primes.begin(), primes.end(), r.frontier.get_ui()) - primes.begin());
            const std::size_t last = static_cast<std::size_t>(std::lower_bound(primes.begin(), primes.end(), F) - primes.begin());
            RingWork w;
            w.network_id = network;
            w.ring_id = r.ring_id;
            w.miner = address;
            w.public_key = key.public_key;
            while (w.segments.size() < per_sig && at <= last) {
                std::size_t end = 0;  // R7: the segment from primes[at], complete at or below primes[last]
                std::uint64_t paid = 0;
                for (std::size_t k = at; k <= last && end == 0; ++k) {
                    if (mpz_kronecker_ui(f.D.get_mpz_t(), primes[k]) != -1) {
                        if (++paid == paid_limit) end = k + 1;
                    } else if (paid > 0 || k + 1 - at == inert_limit) {
                        end = k + 1;
                    }
                }
                if (end == 0) break;
                Segment s;
                s.ring_id = r.ring_id;
                s.start = Integer(static_cast<unsigned long>(primes[at]));
                for (std::size_t j = at; j < end; ++j) {
                    const RowType t = rowType(f.D, Integer(static_cast<unsigned long>(primes[j])));
                    s.rows.push_back(t);
                    if (t != RowType::Inert) s.generators.push_back(bench::generatorFor(f, primes[j]));
                }
                w.segments.push_back(std::move(s));
                if (encode(w).size() + 8000 > max_bytes) {  // room for the signature and key
                    w.segments.pop_back();
                    break;
                }
                at = end;
            }
            if (w.segments.empty()) continue;
            w.start = w.segments.front().start;
            auto sig = signWithKey(key.secret_key, ringWorkSigningPayload(w), error);
            if (!sig) { std::cerr << "ring-mine: " << error << "\n"; return 1; }
            w.signature = *sig;
            const auto result = conn.submit(wire::Message(w), 10, error);
            if (!result) { std::cout << "submit: " << error << std::endl; conn.close(); break; }
            ++counts[std::string("work_") + resultName(result->code)];
            std::cout << "ring " << r.number << " (D=" << f.d << "): " << w.segments.size() << " segment(s) from " << w.start.get_str()
                      << ": " << resultName(result->code) << (result->reason.empty() ? "" : " (" + result->reason + ")") << std::endl;
            if (result->code == wire::ResultCode::Accepted) in_flight[r.number] = {mined, seconds()};
        }
        sleepMs(period);
    }
    std::cout << "summary:";
    for (const auto& [k, v] : counts) std::cout << " " << k << "=" << v;
    std::cout << std::endl;
    return 0;
}

// pipeline-mine: the same work as mine (mining::nextWork), with less waiting. mine spends two round
// trips per submission (STATUS, then SUBMISSION_RESULT) and so four per block. This keeps a
// connection to every --connect validator, keeps up to two STATUS requests in flight on each, and as
// soon as one of them shows a new tip it sends the range that covers the rest of the gap and starts on
// the closing prime. The prime's curve work takes seconds, so it runs beside this loop: a new tip stops
// it and the work on that tip starts at once. Without curve work the two frames go back to back, and the
// validator applies the range first, so the prime finds the gap covered. Results are read as they come.
// Polling stays well under the public-port limits ([74] 50 frames a second per client).
int pipelineMine(const Args& a) {
    const std::string network = a.options.count("network") ? a.options.at("network") : "";
    const std::string key_path = a.options.count("key") ? a.options.at("key") : "";
    if (network.empty() || key_path.empty() || a.connect.empty()) return usage();
    std::string error;
    KeyPair key;
    const std::string pass_file = a.options.count("passphrase-file") ? a.options.at("passphrase-file") : "";
    if (!loadKey(key_path, pass_file, key, error, true)) { std::cerr << "pipeline-mine: " << error << "\n"; return 1; }
    const std::uint64_t chunk = number(a, "chunk", 1000), status_ms = number(a, "status-ms", 60);
    std::atomic<bool> stop{false};  // the search for a prime's curve work
    const mining::CurveFinder finder = curveFinder(a, &stop);
    const double deadline = a.options.count("seconds") ? seconds() + static_cast<double>(number(a, "seconds", 0)) : 0;
    constexpr int kInFlight = 2;

    struct Peer {
        Endpoint endpoint;
        std::unique_ptr<Connection> conn;
        int in_flight = 0;
        double last_sent = 0, retry_at = 0;
        double last_heard = 0;  // 2026-12-22 fix list: a line that stalls answers nothing; connect again
        std::uint64_t height = 0;
    };
    // Seconds without any answer (the miner asks every status-ms): then the line is taken as stalled.
    const double kSilentLimit = std::max(15.0, 5.0 * static_cast<double>(status_ms) / 1000);
    std::vector<Peer> peers;
    for (const auto& c : a.connect) {
        Peer p;
        if (!parseEndpoint(c, p.endpoint, error)) { std::cerr << "pipeline-mine: " << error << "\n"; return 1; }
        p.conn = std::make_unique<Connection>(network);
        peers.push_back(std::move(p));
    }
    std::cout << "miner " << addressOfKey(key.public_key) << " network " << network << std::endl;
    sayCurveWork(a);

    // The block being worked on: the tip its work is anchored to, the frontier our own ranges take it to,
    // and its closing prime once that is ready. A STATUS of the same tip at or below `covered` only shows
    // our own work arriving, so nothing is sent again for it unless one of our submissions was refused or
    // a minute passed (a restarted validator loses its pool).
    wire::Status block;
    bool working = false;  // false until the first STATUS
    Integer covered(-1), last;  // last: the last composite before the closing prime
    std::string frontier_at_send;
    bool refused = false;
    double sent_at = 0;
    std::size_t range_peer = 0;
    std::optional<PrimeSubmission> prime;
    bool prime_sent = false;
    struct Search { Hash256 tip; double at; std::future<std::optional<mining::Work>> result; };
    std::optional<Search> search;
    std::string search_error;  // the search thread's own; read only after its result
    struct Sent { std::string what; double at; Hash256 tip; };
    std::map<Hash256, Sent> waiting;
    std::map<std::string, std::uint64_t> counts;
    std::uint64_t height = 0, dropped = 0;
    struct StopSearch {  // on every way out: the search must end before what it uses goes
        std::atomic<bool>& stop;
        ~StopSearch() { stop = true; }
    };

    auto viewOf = [&](const wire::Status& s, const Integer& accepted) {
        return mining::ChainView{network, s.tip, s.chain_frontier, accepted, s.curve_bits, s.curve_items};
    };
    auto send = [&](Peer& peer, const wire::Message& m, const std::string& what) {
        waiting[sha3(wire::encodeBody(m))] = Sent{what + " at height " + std::to_string(block.height) + " via " + peer.endpoint.text(),
                                                  seconds(), block.tip};
        if (peer.conn->send(m, error)) return true;
        std::cout << "send " << peer.endpoint.text() << ": " << error << std::endl;
        return false;
    };
    // The ranges from `accepted` to the closing prime, at most two at a time; more follow once these are in.
    auto sendRanges = [&](std::size_t i, const Integer& accepted) {
        covered = accepted;
        frontier_at_send = accepted.get_str();
        refused = false;
        sent_at = seconds();
        range_peer = i;
        for (int n = 0; n < 2 && covered < last; ++n) {
            const auto work = mining::nextWork(viewOf(block, covered), key.public_key, key.secret_key, chunk, error, finder);
            if (!work) { std::cerr << "pipeline-mine: " << error << "\n"; return false; }
            const auto& r = std::get<RangeSubmission>(*work);
            if (!send(peers[i], r, "range " + r.start.get_str() + "-" + r.end.get_str())) break;
            covered = r.end;
        }
        return true;
    };
    auto sendPrime = [&] {
        if (!prime || prime_sent || covered < last) return;
        // over the line that had the range, else over the one heard last
        std::size_t to = range_peer;
        auto usable = [&](const Peer& p) { return p.conn->connected() && p.height == block.height; };
        if (!usable(peers[to]) || seconds() - peers[to].last_heard > 2)
            for (std::size_t i = 0; i < peers.size(); ++i)
                if (usable(peers[i]) && (!usable(peers[to]) || peers[i].last_heard > peers[to].last_heard)) to = i;
        if (!usable(peers[to])) return;
        prime_sent = send(peers[to], *prime, "prime " + prime->prime.get_str());
    };
    auto startSearch = [&] {
        stop = false;
        auto run = [&, view = viewOf(block, last)] {
            return mining::nextWork(view, key.public_key, key.secret_key, chunk, search_error, finder);
        };
        const auto how = block.curve_items > 0 ? std::launch::async : std::launch::deferred;
        search.emplace(Search{block.tip, seconds(), std::async(how, run)});
    };
    // Takes the search's result if it is there (a deferred one is made here), and starts the next search.
    auto tendSearch = [&] {
        if (search && search->result.wait_for(std::chrono::seconds(0)) != std::future_status::timeout) {
            auto work = search->result.get();
            const bool current = search->tip == block.tip;
            const double took = seconds() - search->at;
            search.reset();
            if (current && !work) { std::cerr << "pipeline-mine: " << search_error << "\n"; return false; }
            if (current) {
                prime = std::get<PrimeSubmission>(*work);
                if (block.curve_items > 0)
                    std::cout << "curve work for " << prime->prime.get_str() << ": " << static_cast<long>(took * 1000) << " ms" << std::endl;
            } else {
                ++dropped;
            }
        }
        if (!search && working && !prime) startSearch();
        return true;
    };
    auto newBlock = [&](std::size_t i, const wire::Status& s) {
        block = s;
        working = true;
        prime.reset();
        prime_sent = false;
        stop = true;
        if (s.chain_frontier < 0 || s.chain_frontier >= mining::kLargest) {
            std::cerr << "pipeline-mine: the frontier is beyond the reference miner's small-number arithmetic (2^50)\n";
            return false;
        }
        last = Integer(mining::nextPrime(s.chain_frontier.get_ui())) - 1;
        if (!sendRanges(i, s.accepted_frontier)) return false;
        if (!tendSearch() || !tendSearch()) return false;  // without curve work the prime follows at once
        sendPrime();
        return true;
    };
    const StopSearch stop_search{stop};

    while (!g_stop && (deadline == 0 || seconds() < deadline)) {
        const double now = seconds();
        std::vector<pollfd> fds;
        std::vector<Peer*> polled;
        for (auto& p : peers) {
            if (!p.conn->connected()) {
                if (now < p.retry_at) continue;
                p.in_flight = 0;
                if (!p.conn->open(p.endpoint, "", 3, error)) {
                    std::cout << "connect " << p.endpoint.text() << ": " << error << std::endl;
                    p.retry_at = now + 2;
                    continue;
                }
                std::cout << "connected " << p.endpoint.text() << std::endl;
                p.last_heard = now;
            }
            if (now - p.last_heard > kSilentLimit) {
                std::cout << "no answer from " << p.endpoint.text() << " for " << static_cast<int>(kSilentLimit)
                          << " s; connecting again" << std::endl;
                p.conn->close();
                p.retry_at = now;
                continue;
            }
            if (p.in_flight >= kInFlight && now - p.last_sent > 3) p.in_flight = 0;  // an answer was lost
            if (p.in_flight < kInFlight && (now - p.last_sent) * 1000 >= static_cast<double>(status_ms)) {
                if (!p.conn->send(wire::StatusRequest{}, error)) { p.retry_at = now + 1; continue; }
                ++p.in_flight;
                p.last_sent = now;
            }
            fds.push_back({p.conn->fd(), POLLIN, 0});
            polled.push_back(&p);
        }
        if (fds.empty()) { sleepMs(50); continue; }
        ::poll(fds.data(), fds.size(), 5);
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            Peer& p = *polled[i];
            wire::Message m;
            while (p.conn->connected() && p.conn->receive(m, 0.0005, error)) {
                p.last_heard = seconds();
                if (const auto* s = std::get_if<wire::Status>(&m)) {
                    if (p.in_flight > 0) --p.in_flight;
                    p.height = s->height;
                    height = std::max(height, s->height);
                    if (s->height < height) continue;  // another validator is ahead: act on the newest view only
                    if (!working || s->tip != block.tip) {
                        if (!newBlock(static_cast<std::size_t>(&p - peers.data()), *s)) return 1;
                        continue;
                    }
                    const bool again = (refused && s->accepted_frontier.get_str() != frontier_at_send) || seconds() - sent_at > 60;
                    if (again) prime_sent = false;
                    if ((again || s->accepted_frontier > covered || (covered < last && s->accepted_frontier == covered)) &&
                        !sendRanges(static_cast<std::size_t>(&p - peers.data()), s->accepted_frontier))
                        return 1;
                } else if (const auto* r = std::get_if<wire::SubmissionResult>(&m)) {
                    if (r->submission == Hash256{}) {  // refused from the frame's header: busy, back-off
                        if (p.in_flight > 0) --p.in_flight;
                        std::cout << p.endpoint.text() << ": " << resultName(r->code) << " " << r->reason << std::endl;
                        continue;
                    }
                    const auto it = waiting.find(r->submission);
                    if (it == waiting.end()) continue;
                    if (r->code != wire::ResultCode::Accepted && it->second.tip == block.tip) refused = true;
                    ++counts[std::string(it->second.what.rfind("prime", 0) == 0 ? "prime_" : "range_") + resultName(r->code)];
                    std::cout << "submitted " << it->second.what << ": " << resultName(r->code)
                              << (r->reason.empty() ? "" : " (" + r->reason + ")") << " in "
                              << static_cast<long>((seconds() - it->second.at) * 1000) << " ms" << std::endl;
                    waiting.erase(it);
                }
            }
        }
        if (!tendSearch()) return 1;
        sendPrime();
        for (auto it = waiting.begin(); it != waiting.end();)  // answers that never came
            it = seconds() - it->second.at > 30 ? waiting.erase(it) : std::next(it);
    }
    std::cout << "summary: height " << height;
    for (const auto& [k, v] : counts) std::cout << " " << k << "=" << v;
    if (dropped > 0) std::cout << " dropped=" << dropped;
    std::cout << std::endl;
    return 0;
}

std::string tablesNote(const Args& a) {
    const auto gp = a.options.find("gp");
    if (clients::pariHasTables(gp == a.options.end() ? "gp" : gp->second)) return "";
    return ", but SLOW without its data: sudo apt install pari-seadata";
}

// Finds and checks curves as for a block, without a network: is PARI here, and what would 16 items take?
int curveCheck(const Args& a) {
    const unsigned cores = coresFor(a);
    const std::uint64_t bits = number(a, "bits", 176), items = number(a, "items", 4 * cores);
    if (bits < 32 || bits > 256 || items < 1 || items > 256) return usage();
    Hash256 anchor{};
    const auto now = static_cast<std::uint64_t>(std::chrono::system_clock::now().time_since_epoch().count());
    for (int i = 0; i < 8; ++i) anchor[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(now >> (8 * i));
    const auto field_seed = curvework::fieldSeed("curve-check", anchor);
    const auto curve_seed = curvework::curveSeed("curve-check", anchor, "curve-check");
    std::string error;
    auto run = [&](std::uint64_t size, std::uint64_t count, double& took) {
        const Integer q = curvework::fieldPrime(field_seed, static_cast<unsigned>(size));
        std::vector<curvework::Item> found;
        const double start = seconds();
        const auto n = static_cast<std::uint32_t>(count);
        if (!curveFinder(a)(field_seed, curve_seed, q, static_cast<unsigned>(size), n, found, error)) return false;
        took = seconds() - start;
        return curvework::checkBlock(curve_seed, q, curvework::Params{static_cast<unsigned>(size), n}, found, error);
    };
    std::cout << "cores: " << cores << std::endl;
    double took = 0;
    if (!run(80, 1, took)) { std::cout << "PARI: NOT READY. " << error << std::endl; return 1; }
    std::cout << "PARI: ready" << tablesNote(a) << "\nfinding " << items << " curves of " << bits << " bits ..." << std::endl;
    if (!run(bits, items, took)) { std::cout << "failed: " << error << std::endl; return 1; }
    std::cout << items << " curves of " << bits << " bits found and checked in " << took << " s\n"
              << "a block with 16 would take about " << took * 16 / static_cast<double>(items) << " s" << std::endl;
    return 0;
}

// One line at the start of mining: a miner without PARI works only while the curves have at most 62 bits.
void sayCurveWork(const Args& a) {
    if (a.options.count("curve-finder")) return;
    const curvework::Seed seed{};
    std::vector<curvework::Item> found;
    std::string error;
    const bool ready = curveFinder(a)(seed, seed, curvework::fieldPrime(seed, 80), 80, 1, found, error);
    std::cout << "curve work: " << coresFor(a) << " core(s), " << (ready ? "PARI ready" + tablesNote(a) : "no PARI: " + error) << std::endl;
}

int status(const Args& a) {
    std::string error;
    Endpoint e;
    if (!a.options.count("network") || a.connect.empty() || !parseEndpoint(a.connect[0], e, error)) return usage();
    Connection conn(a.options.at("network"));
    if (!conn.open(e, a.options.count("bind") ? a.options.at("bind") : "", 5, error)) { std::cerr << error << "\n"; return 1; }
    const auto s = conn.status(5, error);
    if (!s) { std::cerr << "status: " << error << "\n"; return 1; }
    std::cout << "height: " << s->height << "\ntip: " << hex(s->tip) << "\nchain_frontier: " << s->chain_frontier.get_str()
              << "\naccepted_frontier: " << s->accepted_frontier.get_str() << "\ninstance: " << s->instance.h << " "
              << s->instance.k << "\nround: " << s->round << "\nbuild: " << s->build << "\ncurve_work: " << s->curve_items
              << " items at " << s->curve_bits << " bits\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    if (argc < 2) return usage();
    const std::string command = argv[1];
    Args a;
    if (!parse(argc, argv, a)) return usage();
    try {
        if (command == "keygen" && a.options.count("key")) return keygen(a.options.at("key"));
        if (command == "address" && a.options.count("key")) {
            KeyPair k;
            std::string error;
            if (!readPublicKey(a.options.at("key"), k.public_key, error)) { std::cerr << error << "\n"; return 1; }
            std::cout << addressOfKey(k.public_key) << "\n";
            return 0;
        }
        if (command == "status") return status(a);
        if (command == "curve-check") return curveCheck(a);
        if (command == "mine") return mine(a);
        if (command == "pipeline-mine") return pipelineMine(a);
        if (command == "ring-mine") return ringMine(a);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
