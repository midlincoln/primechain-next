// A3.2 N3: primechain-next-miner, the reference miner (rule 3). It links only the shared library
// (formats, checks, signatures) and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Main-chain mining only, for small numbers (trial division, mining.hpp): it asks a validator for its
// STATUS (tip and frontiers), builds the next range of composites or the closing prime, signs it with
// its key, submits it on the public port and reads the SUBMISSION_RESULT. Ring mining (RING_WORK) is
// not in it yet.
#include "client.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/mining.hpp"

#include <csignal>
#include <iostream>
#include <map>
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
                 "                                        mine ranges and primes, submitting on the public port\n";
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
    const std::uint64_t until_height = number(a, "height", 0);
    const double deadline = a.options.count("seconds") ? seconds() + static_cast<double>(number(a, "seconds", 0)) : 0;
    const Address address = addressOfKey(key.public_key);
    std::cout << "miner " << address << " network " << network << std::endl;

    Connection conn(network);
    std::size_t at = 0;
    std::map<std::string, std::uint64_t> counts;
    std::pair<Hash256, std::string> last{};  // (tip, accepted frontier) of the last submission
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
        if (view_key == last) {  // nothing new decided since the last submission
            sleepMs(period);
            continue;
        }
        const mining::ChainView view{network, status->tip, status->chain_frontier, status->accepted_frontier};
        const auto work = mining::nextWork(view, key.public_key, key.secret_key, chunk, error);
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
        if (result->code == wire::ResultCode::Accepted) last = view_key;
        sleepMs(result->code == wire::ResultCode::Busy ? 1000 : period);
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
              << s->instance.k << "\nround: " << s->round << "\nbuild: " << s->build << "\n";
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
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
