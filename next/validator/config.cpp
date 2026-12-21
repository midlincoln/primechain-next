// A3.2 N2: the validator program's files. See config.hpp and docs/validator-program.md.
#include "config.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace primechain::next::validator {

namespace {

std::string trim(const std::string& s) {
    const auto a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    const auto b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

bool parseU64(const std::string& s, std::uint64_t& v) {
    if (s.empty() || s.size() > 19) return false;
    v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return true;
}

}  // namespace

bool parseEndpoint(const std::string& text, Endpoint& out, std::string& error) {
    const auto colon = text.rfind(':');
    std::uint64_t port = 0;
    in_addr addr{};
    if (colon == std::string::npos || !parseU64(text.substr(colon + 1), port) || port == 0 || port > 65535 ||
        ::inet_pton(AF_INET, text.substr(0, colon).c_str(), &addr) != 1) {
        error = "bad address '" + text + "' (expected a numeric IPv4 address and a port, as 127.0.0.1:19340)";
        return false;
    }
    out.host = text.substr(0, colon);
    out.port = static_cast<std::uint16_t>(port);
    return true;
}

bool readConfig(const std::string& path, Config& out, std::string& error, bool follow) {
    out = Config{};
    out.path = path;
    out.follow = follow;
    std::string text;
    if (!readTextFile(path, text, error)) return false;
    std::istringstream in(text);
    std::string line;
    int number = 0;
    bool has_listen = false;
    while (std::getline(in, line)) {
        ++number;
        if (const auto hash = line.find('#'); hash != std::string::npos) line.resize(hash);
        line = trim(line);
        if (line.empty()) continue;
        const auto eq = line.find('=');
        auto bad = [&](const std::string& why) {
            error = path + ":" + std::to_string(number) + ": " + why;
            return false;
        };
        if (eq == std::string::npos) return bad("expected key = value");
        const std::string key = trim(line.substr(0, eq)), value = trim(line.substr(eq + 1));
        std::uint64_t n = 0;
        if (key == "network") out.network_id = value;
        else if (key == "data_dir") out.data_dir = value;
        else if (key == "genesis") out.genesis_path = value;
        else if (key == "listen") {
            if (!parseEndpoint(value, out.listen, error)) return bad(error);
            has_listen = true;
        } else if (key == "peer") {
            std::istringstream parts(value);
            std::string address, id;
            PeerConfig p;
            if (!(parts >> address >> id) || id.size() != 16 || !parseEndpoint(address, p.address, error))
                return bad("expected peer = <address:port> <key id (16 hex characters)>");
            Bytes check;
            if (!unhex(id, check)) return bad("bad key id");
            p.key_id = id;
            out.peers.push_back(p);
        } else if (key == "dev_miner") {
            if (value != "on" && value != "off") return bad("dev_miner is on or off");
            out.dev_miner = value == "on";
        } else if (key == "dev_miner_period_ms") {
            if (!parseU64(value, n) || n < 10) return bad("bad dev_miner_period_ms");
            out.dev_miner_period_ms = n;
        } else if (key == "dev_miner_chunk") {
            if (!parseU64(value, n) || n < 1 || n > 1024) return bad("bad dev_miner_chunk (1 - 1,024)");
            out.dev_miner_chunk = n;
        } else if (key == "queue_bytes") {
            if (!parseU64(value, n) || n < (1u << 20)) return bad("bad queue_bytes (at least 1 MB)");
            out.queue_bytes = n;
        } else if (key == "queue_frames") {
            if (!parseU64(value, n) || n < 16) return bad("bad queue_frames (at least 16)");
            out.queue_frames = n;
        } else if (key == "public_listen") {
            Endpoint e;
            if (!parseEndpoint(value, e, error)) return bad(error);
            out.public_listen = e;
        } else if (key == "public_queue_bytes") {
            if (!parseU64(value, n) || n < (1u << 20) || n > (1ull << 30)) return bad("bad public_queue_bytes (1 MB - 1 GB)");
            out.public_queue_bytes = n;
        } else if (key == "public_checks_per_turn") {
            if (!parseU64(value, n) || n < 1 || n > 10000) return bad("bad public_checks_per_turn (1 - 10,000)");
            out.public_checks_per_turn = n;
        } else if (key == "public_check_ms") {
            if (!parseU64(value, n) || n < 1 || n > 1000) return bad("bad public_check_ms (1 - 1,000)");
            out.public_check_ms = n;
        } else if (key == "public_read_bytes") {
            if (!parseU64(value, n) || n < (64u << 10) || n > (64u << 20)) return bad("bad public_read_bytes (64 KB - 64 MB)");
            out.public_read_bytes = n;
        } else if (key == "public_send_bytes") {
            if (!parseU64(value, n) || n < (256u << 10) || n > (64u << 20)) return bad("bad public_send_bytes (256 KB - 64 MB)");
            out.public_send_bytes = n;
        } else if (key == "public_idle_ms") {
            if (!parseU64(value, n) || n < 1000 || n > 86400000) return bad("bad public_idle_ms (1 s - 1 day)");
            out.public_idle_ms = n;
        } else if (key == "blocks_listen") {
            Endpoint e;
            if (!parseEndpoint(value, e, error)) return bad(error);
            out.blocks_listen = e;
        } else if (key == "block_peer") {
            Endpoint e;
            if (!parseEndpoint(value, e, error)) return bad(error);
            out.block_peers.push_back(e);
        } else if (key == "upstream") {
            Endpoint e;
            if (!parseEndpoint(value, e, error)) return bad(error);
            out.upstream = e;
        } else if (key == "observer_key") {
            if (value.empty()) return bad("observer_key needs a key file");
            out.observer_key = value;
        } else if (key == "checkpoint_every") {
            if (!parseU64(value, n) || n == 0 || n > 1000000) return bad("checkpoint_every is 1 to 1,000,000 blocks");
            out.checkpoint_every = n;
        } else if (key == "status_json") {
            if (value.empty()) return bad("status_json needs a path");
            out.status_json = value;
        } else if (key == "index") {
            if (value != "true" && value != "false") return bad("index is true or false");
            out.index = value == "true";
        } else if (key == "blocks_chunk_bytes") {
            if (!parseU64(value, n) || n < (64u << 10) || n > (64u << 20)) return bad("bad blocks_chunk_bytes (64 KB - 64 MB)");
            out.blocks_chunk_bytes = n;
        } else if (key == "blocks_serve_bytes") {
            if (!parseU64(value, n) || n < (64u << 10) || n > (1u << 30)) return bad("bad blocks_serve_bytes (64 KB - 1 GB)");
            out.blocks_serve_bytes = n;
        } else if (key == "blocks_idle_ms") {
            if (!parseU64(value, n) || n < 1000 || n > 86400000) return bad("bad blocks_idle_ms (1 s - 1 day)");
            out.blocks_idle_ms = n;
        } else if (key == "catchup_gap") {
            if (!parseU64(value, n) || n < 1 || n > 1000000) return bad("bad catchup_gap (1 - 1,000,000)");
            out.catchup_gap = n;
        } else if (key == "catchup_batch") {
            if (!parseU64(value, n) || n < 1 || n > 1000) return bad("bad catchup_batch (1 - 1,000)");
            out.catchup_batch = n;
        } else if (key == "catchup_timeout_ms") {
            if (!parseU64(value, n) || n < 1000 || n > 600000) return bad("bad catchup_timeout_ms (1 s - 10 min)");
            out.catchup_timeout_ms = n;
        } else if (key == "catchup_ban_s") {
            if (!parseU64(value, n) || n < 1 || n > 86400) return bad("bad catchup_ban_s (1 s - 1 day)");
            out.catchup_ban_s = n;
        } else if (key == "catchup_poll_ms") {
            if (!parseU64(value, n) || n < 50 || n > 600000) return bad("bad catchup_poll_ms (50 ms - 10 min)");
            out.catchup_poll_ms = n;
        } else if (key == "catchup_apply_ms") {
            if (!parseU64(value, n) || n < 1 || n > 10000) return bad("bad catchup_apply_ms (1 ms - 10 s)");
            out.catchup_apply_ms = n;
        } else if (key == "scrub_budget_percent") {
            if (!parseU64(value, n) || n > 50) return bad("bad scrub_budget_percent (0 - 50)");
            out.scrub_budget_percent = n;
        } else if (key == "verify_on_start") {
            if (value != "on" && value != "off") return bad("verify_on_start is on or off");
            out.verify_on_start = value == "on";
        } else return bad("unknown key '" + key + "'");
    }
    if (!out.observer_key.empty() && !follow) {
        error = path + ": observer_key is for followers only (an observer never votes or signs blocks)";
        return false;
    }
    if (!out.status_json.empty() && !out.index) {
        error = path + ": status_json needs index = true (the status file is built from the index)";
        return false;
    }
    if (follow) {
        if (out.network_id.empty() || out.data_dir.empty() || out.genesis_path.empty() || out.block_peers.empty()) {
            error = path + ": a follower needs network, data_dir, genesis and at least one block_peer";
            return false;
        }
        if (has_listen || !out.peers.empty() || out.dev_miner) {
            error = path + ": a follower takes no listen, peer or dev_miner lines (it is not a validator)";
            return false;
        }
        if (!out.public_listen) out.public_listen = Endpoint{"127.0.0.1", 9339};
        out.listen = Endpoint{"0.0.0.0", 0};
    } else if (out.network_id.empty() || out.data_dir.empty() || out.genesis_path.empty() || !has_listen) {
        error = path + ": network, data_dir, genesis and listen are required";
        return false;
    } else if (out.upstream) {
        error = path + ": upstream is for followers only";
        return false;
    } else if (out.index) {
        error = path + ": index is for followers only (a validator keeps no index: rule 7, F13)";
        return false;
    }
    // Rule 5: never v1's ports, whatever the config says.
    auto v1 = [](std::uint16_t port) { return port >= 8339 && port <= 8341; };
    if (v1(out.listen.port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    for (const auto& p : out.peers)
        if (v1(p.address.port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    if (out.public_listen && v1(out.public_listen->port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    if (out.public_listen && out.public_listen->port == out.listen.port) {
        error = path + ": public_listen and listen must be different ports (rule 7)";
        return false;
    }
    if (out.blocks_listen && (v1(out.blocks_listen->port) || out.blocks_listen->port == out.listen.port ||
                              (out.public_listen && out.blocks_listen->port == out.public_listen->port))) {
        error = path + ": blocks_listen must differ from listen and public_listen, and is never 8339-8341";
        return false;
    }
    for (const auto& e : out.block_peers)
        if (v1(e.port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    if (out.upstream && v1(out.upstream->port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    // Test networks only: an in-process miner (it signs submissions with its own key, miner.key).
    if (out.dev_miner && out.network_id.rfind("test-", 0) != 0) {
        error = path + ": dev_miner is allowed only on networks whose ID starts with 'test-'";
        return false;
    }
    return true;
}

bool readGenesisFile(const std::string& path, GenesisFile& out, std::string& error) {
    out = GenesisFile{};
    std::string text;
    if (!readTextFile(path, text, error)) return false;
    std::istringstream in(text);
    std::string line;
    int number = 0;
    while (std::getline(in, line)) {
        ++number;
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        std::istringstream parts(line);
        std::string word, a, b;
        parts >> word;
        auto bad = [&](const std::string& why) {
            error = path + ":" + std::to_string(number) + ": " + why;
            return false;
        };
        if (word == "network") {
            if (!(parts >> a)) return bad("expected network <id>");
            out.network_id = a;
        } else if (word == "validator") {
            Bytes raw;
            ValidatorRecord record;
            std::string inner;
            if (!(parts >> a) || !unhex(a, raw) || !decode(raw, record, Limits{}, inner)) return bad("bad validator record " + inner);
            out.genesis.validators.push_back(record);
        } else if (word == "parameter") {
            std::uint64_t id = 0, value = 0;
            if (!(parts >> a >> b) || !parseU64(a, id) || !parseU64(b, value) || !findParam(static_cast<std::uint32_t>(id)))
                return bad("expected parameter <id> <value>");
            out.parameters[static_cast<std::uint32_t>(id)] = value;
        } else if (word == "side_start") {
            std::uint64_t value = 0;
            if (!(parts >> a) || !parseU64(a, value) || value < 6 || value > (1ull << 62) || (parts >> b))
                return bad("expected side_start <integer>, 6 to 2^62");
            out.side_start = value;
        } else if (word == "lien_min_grace" || word == "auction_blocks") {
            std::uint64_t value = 0;
            if (!(parts >> a) || !parseU64(a, value) || value < 2 || value > 10000000 || (parts >> b))
                return bad("expected " + word + " <blocks>, 2 to 10,000,000");
            (word == "auction_blocks" ? out.auction_blocks : out.lien_min_grace) = value;
        } else {
            return bad("unknown line '" + word + "'");
        }
    }
    if (out.network_id.empty() || out.genesis.validators.empty()) {
        error = path + ": a network and at least one validator are required";
        return false;
    }
    return true;
}

bool writeGenesisFile(const std::string& path, const GenesisFile& file, std::string& error) {
    std::string text = "# PrimeChain Next genesis (A3.2 N2)\nnetwork " + file.network_id + "\n";
    for (const auto& v : file.genesis.validators) text += "validator " + hex(encode(v)) + "\n";
    for (const auto& [id, value] : file.parameters)
        text += "parameter " + std::to_string(id) + " " + std::to_string(static_cast<std::uint64_t>(value)) + "\n";
    const Policy standard;
    if (file.lien_min_grace != standard.lien_min_grace) text += "lien_min_grace " + std::to_string(file.lien_min_grace) + "\n";
    if (file.auction_blocks != standard.auction_blocks) text += "auction_blocks " + std::to_string(file.auction_blocks) + "\n";
    if (file.side_start != 0) text += "side_start " + std::to_string(file.side_start) + "\n";
    return writeNewFile(path, text, 0644, error);
}

Policy policyFor(const GenesisFile& file) {
    Policy p;
    p.network_id = file.network_id;
    p.parameters = file.parameters;
    p.lien_min_grace = file.lien_min_grace;
    p.auction_blocks = file.auction_blocks;
    p.side_start = file.side_start;
    return p;
}

Hash256 genesisHash(const Policy& policy, const Genesis& genesis) {
    const Engine e(policy, genesis);  // throws on an invalid binding
    Writer w;
    w.text("primechain-next/genesis");
    w.varint(1);
    w.hash(policy.digest());
    w.hash(e.validatorSetDigest());
    w.hash(e.tip());
    return sha3(w.data());
}

bool readRecordFile(const std::string& path, ValidatorRecord& out, std::string& error) {
    std::string text;
    if (!readTextFile(path, text, error)) return false;
    Bytes raw;
    std::string inner;
    if (!unhex(trim(text), raw) || !decode(raw, out, Limits{}, inner)) {
        error = "bad validator record in " + path + " " + inner;
        return false;
    }
    return true;
}

}  // namespace primechain::next::validator
