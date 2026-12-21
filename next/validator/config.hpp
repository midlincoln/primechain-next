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
    // A3.2 N4: block files and catch-up (docs/validator-program.md). The block-file port serves certified
    // blocks by height (9341 on the real hosts, rule 5; 19600 and up in tests); block peers are where this
    // node fetches them when it is behind. All local settings: they change nothing anyone may send.
    std::optional<Endpoint> blocks_listen;
    std::vector<Endpoint> block_peers;
    std::size_t blocks_chunk_bytes{4u << 20};   // a chunk served holds about this much (at least one height)
    std::size_t blocks_serve_bytes{8u << 20};   // chunks served per loop turn, at most (bytes)
    std::uint64_t blocks_idle_ms{120000};       // a block-file connection silent this long is closed
    std::uint64_t catchup_gap{3};               // blocks behind a block peer before catching up by block files
    std::uint64_t catchup_batch{128};           // heights asked per request
    std::uint64_t catchup_timeout_ms{15000};    // a catch-up session without progress this long fails
    std::uint64_t catchup_ban_s{600};           // a peer that served a bad block is not used this long
    std::uint64_t catchup_poll_ms{1000};        // the block peers' heights are asked this often
    std::uint64_t catchup_apply_ms{50};         // verified heights are applied for at most this long per turn
    // State store design section 10: the start check is constant time; the background scrub checks the
    // whole store and block file in slices, using at most this share of one core (0: off).
    std::uint64_t scrub_budget_percent{5};
    bool verify_on_start{false};                // also the full check at every start (slow at large sizes)
    // A3.2 N4: follower mode (`follow`): no consensus key; it syncs by block files, keeps following, serves
    // its public port (127.0.0.1:9339 unless public_listen says otherwise) and forwards submissions to
    // `upstream`, a validator's public port.
    bool follow{false};
    std::optional<Endpoint> upstream;
    // T1a: a follower keeps an index (<data_dir>/index/) and serves its local query socket
    // (<data_dir>/query.sock). Followers only: a validator refuses it (rule 7, F13: validators stay lean).
    bool index{false};
    // T1b: with `index`, the status file for a launch page (status_file.hpp); empty: none.
    std::string status_json;
    // T1b: an observer (a follower with its own key) signs a checkpoint every `checkpoint_every` blocks
    // into <data_dir>/checkpoints.log (checkpoint.hpp). Followers only; empty: not an observer.
    std::string observer_key;
    std::uint64_t checkpoint_every{100};
};
// Lines "key = value"; '#' starts a comment. Unknown keys are refused. `follow`: the config of a follower
// (no `listen`, `peer` or dev miner; at least one `block_peer`).
bool readConfig(const std::string& path, Config& out, std::string& error, bool follow = false);

// The genesis file (text): "network <id>", then "validator <hex of the canonical record>" lines and
// optional "parameter <id> <value>" lines (starting values of the table, D20).
struct GenesisFile {
    std::string network_id;
    Genesis genesis;
    ParameterValues parameters;
    // Test networks: a shorter least grace and auction of a ring mortgage, in blocks (lines "lien_min_grace N"
    // and "auction_blocks N"). Without the lines a network has the protocol's 30 days and a week.
    std::uint64_t lien_min_grace{Policy{}.lien_min_grace};
    std::uint64_t auction_blocks{Policy{}.auction_blocks};
    std::uint64_t side_start{0};    // "side_start S": a side chain starting above S (side-chains.md; experiment)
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
