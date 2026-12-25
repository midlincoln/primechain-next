// A3.2 N2: primechain-next-validator, the validator program (rule 3: one program, subcommands).
// See docs/validator-program.md.
#include "primechain_next/stark_plonky3.hpp"
#include "config.hpp"
#include "daemon.hpp"
#include "index.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"

#include <openssl/crypto.h>

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <sys/stat.h>

using namespace primechain::next;
using namespace primechain::next::validator;
namespace fs = std::filesystem;

namespace {

int usage() {
    std::cerr << "usage: primechain-next-validator <command> [options]\n"
                 "  init --data-dir DIR --network ID       new keys (consensus, payout, miner) and the validator record\n"
                 "  genesis --network ID --out FILE [--lien-min-grace N] [--auction-blocks N] RECORD...\n"
                 "                                              a genesis file from validator record files (the\n"
                 "                                              two periods, in blocks: test networks only)\n"
                 "  run --config FILE                      run the validator\n"
                 "  follow --config FILE                   run a follower: no consensus key; it syncs and follows the\n"
                 "                                         chain by block files and serves a local public port\n"
                 "  observer-key --key FILE                an observer's own key (hybrid, plain file); with observer_key\n"
                 "                                         in a follower's config it signs checkpoints\n"
                 "  reindex --config FILE                  rebuild a stopped follower's index (index = true) from its store\n"
                 "  verify --config FILE                   check a stopped node's state store against its records and its tip block\n"
                 "  status --config FILE                   status, over the local operator socket\n"
                 "  stop --config FILE                     stop it, over the local operator socket\n"
                 "  version                                the build commit\n";
    return 64;
}

// --name value pairs, then positional arguments.
bool parseArgs(int argc, char** argv, std::map<std::string, std::string>& options, std::vector<std::string>& rest) {
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--", 0) == 0) {
            if (i + 1 >= argc) return false;
            options[a.substr(2)] = argv[++i];
        } else {
            rest.push_back(a);
        }
    }
    return true;
}

int init(const std::string& dir, const std::string& network) {
    std::error_code ec;
    if (fs::exists(dir + "/consensus.key", ec)) {
        std::cerr << "init: " << dir << " already holds keys; nothing changed\n";
        return 1;
    }
    fs::create_directories(dir, ec);
    if (ec) {
        std::cerr << "init: cannot create " << dir << ": " << ec.message() << "\n";
        return 1;
    }
    ::chmod(dir.c_str(), 0700);
    std::string error;
    auto consensus = newKey(error), payout = newKey(error), miner = newKey(error);
    if (!consensus || !payout || !miner) {
        std::cerr << "init: key generation failed: " << error << "\n";
        return 1;
    }
    ValidatorRecord record;
    record.consensus_key = consensus->public_key;
    record.payout_key = payout->public_key;
    record.payout_address = addressOfKey(payout->public_key);
    const Bytes payload = validatorBindingPayload(network, record);
    auto cs = signWithKey(consensus->secret_key, payload, error);
    auto ps = signWithKey(payout->secret_key, payload, error);
    if (!cs || !ps) {
        std::cerr << "init: signing the record failed: " << error << "\n";
        return 1;
    }
    record.consensus_signature = *cs;
    record.payout_signature = *ps;
    if (!writeKeyFile(dir + "/consensus.key", *consensus, error) || !writeKeyFile(dir + "/payout.key", *payout, error) ||
        !writeKeyFile(dir + "/miner.key", *miner, error)) {
        std::cerr << "init: " << error << "\n";
        return 1;
    }
    {
        std::FILE* f = std::fopen((dir + "/record.txt").c_str(), "wx");
        if (!f) {
            std::cerr << "init: cannot create record.txt: " << std::strerror(errno) << "\n";
            return 1;
        }
        std::fprintf(f, "%s\n", hex(encode(record)).c_str());
        std::fclose(f);
    }
    std::cout << "key_id: " << keyId(consensus->public_key) << "\n"
              << "record: " << dir << "/record.txt\n";
    return 0;
}

// `grace` and `auction`: a test network's shorter ring mortgage periods, in blocks (empty: the protocol's).
int genesis(const std::string& network, const std::string& out, const std::vector<std::string>& records, const std::string& grace,
            const std::string& auction) {
    GenesisFile g;
    g.network_id = network;
    for (const auto& [text, value] : {std::pair{&grace, &g.lien_min_grace}, std::pair{&auction, &g.auction_blocks}}) {
        if (text->empty()) continue;
        if (text->size() > 8 || text->find_first_not_of("0123456789") != std::string::npos || std::stoull(*text) < 2 ||
            std::stoull(*text) > 10000000) {
            std::cerr << "genesis: --lien-min-grace and --auction-blocks take 2 to 10,000,000 blocks\n";
            return 64;
        }
        *value = std::stoull(*text);
    }
    for (const auto& path : records) {
        ValidatorRecord r;
        std::string error;
        if (!readRecordFile(path, r, error)) {
            std::cerr << "genesis: " << error << "\n";
            return 1;
        }
        g.genesis.validators.push_back(r);
    }
    try {
        const Hash256 h = genesisHash(policyFor(g), g.genesis);
        std::string error;
        if (!writeGenesisFile(out, g, error)) {
            std::cerr << "genesis: " << error << "\n";
            return 1;
        }
        std::cout << "genesis: " << hex(h) << "\n";
    } catch (const std::exception& e) {
        std::cerr << "genesis: invalid: " << e.what() << "\n";
        return 1;
    }
    return 0;
}

// State store `verify` (docs/state-store-design.md section 5): the node must be stopped.
int verifyCommand(const Config& config) {
    const int lock = ::open((config.data_dir + "/LOCK").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || ::flock(lock, LOCK_EX | LOCK_NB) != 0) {
        std::cerr << "verify: another process is using " << config.data_dir << " (stop the node first)\n";
        if (lock >= 0) ::close(lock);
        return 1;
    }
    std::string error;
    GenesisFile g;
    int rc = 1;
    if (!readGenesisFile(config.genesis_path, g, error)) {
        std::cerr << "verify: " << error << "\n";
    } else {
        try {
            const auto t0 = std::chrono::steady_clock::now();
            auto e = Engine::open(config.data_dir + "/chain", policyFor(g), g.genesis, error);
            if (!e) {
                std::cerr << "verify: cannot open the chain store: " << error << "\n";
            } else if (!e->verifyState(error, /*block_file=*/true)) {
                std::cerr << "verify: FAILED at height " << e->height() << ": " << error << "\n";
            } else {
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "verify: ok at height " << e->height() << ", state root " << hex(e->stateRoot()) << " (" << ms << " ms)\n";
                rc = 0;
            }
        } catch (const std::exception& ex) {
            std::cerr << "verify: " << ex.what() << "\n";
        }
    }
    ::close(lock);
    return rc;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const std::string command = argv[1];
    std::map<std::string, std::string> options;
    std::vector<std::string> rest;
    if (!parseArgs(argc, argv, options, rest)) return usage();
    if (command == "version") {
        std::cout << buildCommit() << "\n";
        return 0;
    }
    if (command == "observer-key") {  // T1b: an observer's own key (a plain file, like the consensus key)
        if (!options.count("key")) return usage();
        Seed seed{};
        std::string error;
        if (!randomSeed(seed)) { std::cerr << "no randomness\n"; return 1; }
        const auto key = hybridKeyFromSeed(seed, error);
        const auto words = seedToWords(seed);
        seed.fill(0);
        if (!key) { std::cerr << error << "\n"; return 1; }
        KeyPair pair{key->public_key, key->secret_key};
        if (!writeKeyFile(options["key"], pair, error)) { std::cerr << error << "\n"; return 1; }
        std::cout << "observer " << addressOfKey(pair.public_key) << "\n"
                  << "backup words (write them down; they recreate this key with `primechain-next-wallet restore --plain --key FILE`):\n";
        for (std::size_t i = 0; i < words.size(); ++i) std::cout << words[i] << (i % 6 == 5 ? "\n" : " ");
        std::cout << "add to the follower's config: observer_key = " << options["key"] << "\n";
        OPENSSL_cleanse(pair.secret_key.data(), pair.secret_key.size());
        return 0;
    }
    if (command == "init") {
        if (!options.count("data-dir") || !options.count("network")) return usage();
        return init(options["data-dir"], options["network"]);
    }
    if (command == "genesis") {
        if (!options.count("network") || !options.count("out") || rest.empty()) return usage();
        return genesis(options["network"], options["out"], rest, options["lien-min-grace"], options["auction-blocks"]);
    }
    if (command == "reindex") {  // T1a: a follower's config; the follower must be stopped
        if (!options.count("config")) return usage();
        Config config;
        std::string error;
        if (!readConfig(options["config"], config, error, true)) {
            std::cerr << "config: " << error << "\n";
            return 1;
        }
        return reindexCommand(config);
    }
    if (command == "verify") {  // a validator's or a follower's config; the node must be stopped
        if (!options.count("config")) return usage();
        Config config;
        std::string error;
        if (!readConfig(options["config"], config, error, false) && !readConfig(options["config"], config, error, true)) {
            std::cerr << "config: " << error << "\n";
            return 1;
        }
        return verifyCommand(config);
    }
    if (command == "run" || command == "follow" || command == "status" || command == "stop") {
        if (!options.count("config")) return usage();
        Config config;
        std::string error;
        // status and stop work with a validator's or a follower's config (only data_dir is used)
        if (!readConfig(options["config"], config, error, command == "follow") &&
            (command == "run" || command == "follow" || !readConfig(options["config"], config, error, true))) {
            std::cerr << "config: " << error << "\n";
            return 1;
        }
        if (command == "run" && !primechain_next::stark::havePlonky3()) {
            std::cerr << "this program was built without the second cash verifier (PRIMECHAIN_WITHOUT_PLONKY3): it can follow, "
                         "but not validate\n";
            return 1;
        }
        if (command == "run" || command == "follow") return runValidator(config);
        return controlCommand(config, command);
    }
    return usage();
}
