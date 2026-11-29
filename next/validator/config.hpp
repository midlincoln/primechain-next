#pragma once
// A3.2 N2: the validator program's files (docs/validator-program.md): the config file, key files,
// the validator record and the genesis file.
#include "primechain_next/engine.hpp"

#include <optional>
#include <string>
#include <vector>

namespace primechain::next::validator {

std::string hex(const Bytes& data);
std::string hex(const Hash256& h);
bool unhex(const std::string& text, Bytes& out);
bool randomBytes(std::uint8_t* out, std::size_t n);

// A key file: "PCNXKEY1" || bytes(public) || bytes(secret) || SHA3-256 of what precedes; mode 0600.
struct KeyPair {
    Bytes public_key;
    Bytes secret_key;
};
bool writeKeyFile(const std::string& path, const KeyPair& key, std::string& error);  // refuses to overwrite
bool readKeyFile(const std::string& path, KeyPair& key, std::string& error);
std::optional<KeyPair> newKey(std::string& error);

// The key ID of a consensus key: the first 8 bytes of sha3 of the key, in hex (16 characters).
std::string keyId(const Bytes& consensus_key);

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
