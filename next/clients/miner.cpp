// A3.2 N3: primechain-next-miner, the reference miner (rule 3). It links only the shared library
// (formats, checks, signatures) and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Main-chain mining only, for small numbers (trial division, mining.hpp): it asks a validator for its
// STATUS (tip and frontiers), builds the next range of composites or the closing prime, signs it with
// its key, submits it on the public port and reads the SUBMISSION_RESULT. Ring mining (RING_WORK) is
// not in it yet.
#include "client.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/mining.hpp"
#include "primechain_next/parameters.hpp"
#include "primechain_next/rings.hpp"
#include "../bench/quadratic_fields.hpp"

#include <poll.h>

#include <csignal>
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
                 "  mine --network ID --key FILE --connect HOST:PORT [--connect HOST:PORT ...]\n"
                 "       [--bind ADDR] [--chunk N (1,000)] [--period-ms MS (200)] [--seconds S] [--height H]\n"
                 "       [--passphrase-file FILE]       for a locked key file (else PRIMECHAIN_NEXT_WALLET_PASSPHRASE)\n"
                 "       [--curve-finder CMD]           curve work above 62 bits, e.g.\n"
                 "                                        \"python3 next/tools/curvework/find.py find\" (docs/curve-work.md)\n"
                 "                                        mine ranges and primes, submitting on the public port\n"
                 "  pipeline-mine --network ID --key FILE --connect HOST:PORT [--connect HOST:PORT ...]\n"
                 "       [--chunk N (1,000)] [--status-ms MS (60)] [--seconds S] [--passphrase-file FILE] [--curve-finder CMD]\n"
                 "                                        as mine, but polls every validator at once and sends the\n"
                 "                                        range and the closing prime back to back (one round trip)\n"
                 "  ring-mine --network ID --key FILE --connect HOST:PORT --query PATH --vectors FILE\n"
                 "       [--rings N,M,...] [--period-ms MS (3,000)] [--seconds S] [--passphrase-file FILE]\n"
                 "                                        mine the open rings (T4): rows up to the chain frontier,\n"
                 "                                        certificates and units from the vectors file\n";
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

// Curve work: an external finder if --curve-finder is given, else the built-in one (small fields only).
mining::CurveFinder curveFinder(const Args& a) {
    const auto it = a.options.find("curve-finder");
    return it == a.options.end() ? mining::CurveFinder{} : mining::externalCurveFinder(it->second);
}

std::uint64_t number(const Args& a, const std::string& key, std::uint64_t fallback) {
    const auto it = a.options.find(key);
    return it == a.options.end() ? fallback : std::strtoull(it->second.c_str(), nullptr, 10);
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

int ringMine(const Args& a) {
    const std::string network = a.options.count("network") ? a.options.at("network") : "";
    const std::string key_path = a.options.count("key") ? a.options.at("key") : "";
    const std::string query_path = a.options.count("query") ? a.options.at("query") : "";
    const std::string vectors = a.options.count("vectors") ? a.options.at("vectors") : "";
    if (network.empty() || key_path.empty() || a.connect.empty() || query_path.empty() || vectors.empty()) return usage();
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
    for (auto& f : bench::loadFields(vectors, 1u << 20)) fields.emplace(f.id, std::move(f));
    std::set<Hash256> tabled;
    const std::uint64_t period = number(a, "period-ms", 3000);
    const double deadline = a.options.count("seconds") ? seconds() + static_cast<double>(number(a, "seconds", 0)) : 0;
    const std::uint64_t paid_limit = paramStart(Param::SegmentPaidRows), inert_limit = paramStart(Param::SegmentInertRows);
    const std::uint64_t per_sig = paramStart(Param::SegmentsPerSignature);
    const std::size_t max_bytes = static_cast<std::size_t>(paramStart(Param::MiningMessageBytes));
    const Address address = addressOfKey(key.public_key);
    std::cout << "ring miner " << address << " network " << network << ", " << fields.size() << " certificates" << std::endl;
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
// soon as one of them shows a new tip or accepted frontier it builds the range that covers the rest
// of the gap and the closing prime, and writes both frames back to back on that connection: the
// validator applies the range first, so the prime finds the gap covered. Results are read as they
// come. Polling stays well under the public-port limits ([74] 50 frames a second per client).
int pipelineMine(const Args& a) {
    const std::string network = a.options.count("network") ? a.options.at("network") : "";
    const std::string key_path = a.options.count("key") ? a.options.at("key") : "";
    if (network.empty() || key_path.empty() || a.connect.empty()) return usage();
    std::string error;
    KeyPair key;
    const std::string pass_file = a.options.count("passphrase-file") ? a.options.at("passphrase-file") : "";
    if (!loadKey(key_path, pass_file, key, error, true)) { std::cerr << "pipeline-mine: " << error << "\n"; return 1; }
    const std::uint64_t chunk = number(a, "chunk", 1000), status_ms = number(a, "status-ms", 60);
    const mining::CurveFinder finder = curveFinder(a);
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

    // What was last sent for the current tip: the frontier our own range takes it to. A STATUS of the
    // same tip at or below that only shows our own work arriving, so nothing is sent again for it
    // unless one of our submissions was refused or a minute passed (a restarted validator loses its pool).
    Hash256 sent_tip{};
    Integer covered(-1);
    std::string frontier_at_send;
    bool refused = false;
    double sent_at = 0;
    struct Sent { std::string what; double at; Hash256 tip; };
    std::map<Hash256, Sent> waiting;
    std::map<std::string, std::uint64_t> counts;
    std::uint64_t height = 0;

    auto submit = [&](Peer& peer, const wire::Status& s) {
        mining::ChainView view{network, s.tip, s.chain_frontier, s.accepted_frontier, s.curve_bits, s.curve_items};
        std::vector<mining::Work> works;
        while (works.size() < 2) {
            auto work = mining::nextWork(view, key.public_key, key.secret_key, chunk, error, finder);
            if (!work) { std::cerr << "pipeline-mine: " << error << "\n"; return false; }
            works.push_back(*work);
            if (std::holds_alternative<PrimeSubmission>(*work)) break;
            view.accepted_frontier = std::get<RangeSubmission>(*work).end;
        }
        sent_tip = s.tip;
        frontier_at_send = s.accepted_frontier.get_str();
        covered = std::holds_alternative<RangeSubmission>(works.front()) ? Integer(std::get<RangeSubmission>(works.front()).end)
                                                                         : s.accepted_frontier;
        refused = false;
        sent_at = seconds();
        for (const auto& work : works) {
            const wire::Message m = std::visit([](const auto& x) { return wire::Message(x); }, work);
            const bool prime = std::holds_alternative<PrimeSubmission>(work);
            const std::string what = prime ? "prime " + std::get<PrimeSubmission>(work).prime.get_str()
                                           : "range " + std::get<RangeSubmission>(work).start.get_str() + "-" +
                                                 std::get<RangeSubmission>(work).end.get_str();
            waiting[sha3(wire::encodeBody(m))] = Sent{what + " at height " + std::to_string(s.height) + " via " + peer.endpoint.text(), sent_at, s.tip};
            if (!peer.conn->send(m, error)) { std::cout << "send " << peer.endpoint.text() << ": " << error << std::endl; break; }
        }
        return true;
    };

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
                    const bool act = s->tip != sent_tip || s->accepted_frontier > covered ||
                                     (refused && s->accepted_frontier.get_str() != frontier_at_send) ||
                                     seconds() - sent_at > 60;
                    if (act && !submit(p, *s)) return 1;
                } else if (const auto* r = std::get_if<wire::SubmissionResult>(&m)) {
                    if (r->submission == Hash256{}) {  // refused from the frame's header: busy, back-off
                        if (p.in_flight > 0) --p.in_flight;
                        std::cout << p.endpoint.text() << ": " << resultName(r->code) << " " << r->reason << std::endl;
                        continue;
                    }
                    const auto it = waiting.find(r->submission);
                    if (it == waiting.end()) continue;
                    if (r->code != wire::ResultCode::Accepted && it->second.tip == sent_tip) refused = true;
                    ++counts[std::string(it->second.what.rfind("prime", 0) == 0 ? "prime_" : "range_") + resultName(r->code)];
                    std::cout << "submitted " << it->second.what << ": " << resultName(r->code)
                              << (r->reason.empty() ? "" : " (" + r->reason + ")") << " in "
                              << static_cast<long>((seconds() - it->second.at) * 1000) << " ms" << std::endl;
                    waiting.erase(it);
                }
            }
        }
        for (auto it = waiting.begin(); it != waiting.end();)  // answers that never came
            it = seconds() - it->second.at > 30 ? waiting.erase(it) : std::next(it);
    }
    std::cout << "summary: height " << height;
    for (const auto& [k, v] : counts) std::cout << " " << k << "=" << v;
    std::cout << std::endl;
    return 0;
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
        if (command == "mine") return mine(a);
        if (command == "pipeline-mine") return pipelineMine(a);
        if (command == "ring-mine") return ringMine(a);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
