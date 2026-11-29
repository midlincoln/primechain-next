#pragma once
// A3.2 N2: the validator program's files (docs/validator-program.md): the config file, key files,
// the validator record and the genesis file.
#include "primechain_next/engine.hpp"
#include "primechain_next/keyfile.hpp"

#include <optional>
#include <string>
#include <vector>

namespace primechain::next::validator {

struct Endpoint {
    std::string host;  // numeric IPv4 address
    std::uint16_t port{0};
    std::string text() const { return host + ":" + std::to_string(port); }
};
bool parseEndpoint(const std::string& text, Endpoint& out, std::string& error);

struct PeerConfig {
    Endpoint address;
    std::string key_id;  // the consensus key expected there (keyId)
};

struct Config {
    std::string path;
    std::string network_id;
    std::string data_dir;
    std::string genesis_path;
    Endpoint listen;
    std::vector<PeerConfig> peers;
    bool dev_miner{false};                // test networks only: mine ranges and primes in process
    std::uint64_t dev_miner_period_ms{250};
    std::uint64_t dev_miner_chunk{1000};
    std::size_t queue_bytes{32u << 20};   // per peer send queue, at most (bytes)
    std::size_t queue_frames{10000};      // per peer send queue, at most (frames)
    // A3.2 N3: the public port (miners, wallets). Off unless public_listen is set; 9339 on the real
    // hosts (rule 5). The per-client limits are parameters 15 and 74-79 (the table, D20); these are
    // local settings of this validator's event loop (they do not change what anyone may send).
    std::optional<Endpoint> public_listen;
    std::size_t public_queue_bytes{16u << 20};  // submissions waiting for their check, in all (bytes)
    std::size_t public_checks_per_turn{32};     // submissions checked per loop turn, at most
    std::uint64_t public_check_ms{20};          // and for at most this long per turn
    std::size_t public_read_bytes{1u << 20};    // bytes read from all public connections per turn
    std::size_t public_send_bytes{1u << 20};    // replies waiting per public connection, at most
    std::uint64_t public_idle_ms{120000};       // a public connection silent this long is closed
};
// Lines "key = value"; '#' starts a comment. Unknown keys are refused.
bool readConfig(const std::string& path, Config& out, std::string& error);

// The genesis file (text): "network <id>", then "validator <hex of the canonical record>" lines and
// optional "parameter <id> <value>" lines (starting values of the table, D20).
struct GenesisFile {
    std::string network_id;
    Genesis genesis;
    ParameterValues parameters;
};
bool readGenesisFile(const std::string& path, GenesisFile& out, std::string& error);
bool writeGenesisFile(const std::string& path, const GenesisFile& file, std::string& error);
Policy policyFor(const GenesisFile& file);
// The genesis hash exchanged in the handshake: sha3 over the policy digest (network, limits,
// starting parameters), the genesis validator set's digest and the hash of the genesis tip.
Hash256 genesisHash(const Policy& policy, const Genesis& genesis);

// The validator record file: one line, the hex of the canonical record.
bool readRecordFile(const std::string& path, ValidatorRecord& out, std::string& error);

}  // namespace primechain::next::validator
