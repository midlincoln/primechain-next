// A3.2 N2: the validator program's files. See config.hpp and docs/validator-program.md.
#include "config.hpp"

#include "primechain/crypto/signature.hpp"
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
constexpr char kKeyMagic[8] = {'P', 'C', 'N', 'X', 'K', 'E', 'Y', '1'};

std::string trim(const std::string& s) {
    const auto a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    const auto b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

bool readText(const std::string& path, std::string& out, std::string& error) {
    std::ifstream in(path);
    if (!in) { error = "cannot read " + path + ": " + std::strerror(errno); return false; }
    std::stringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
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

bool writeNew(const std::string& path, const std::string& data, mode_t mode, std::string& error) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (fd < 0) { error = "cannot create " + path + ": " + std::strerror(errno); return false; }
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write " + path + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) { error = "fsync " + path + ": " + std::strerror(errno); return false; }
    return true;
}
}  // namespace

std::string hex(const Bytes& data) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (auto b : data) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

std::string hex(const Hash256& h) { return hex(Bytes(h.begin(), h.end())); }

bool unhex(const std::string& text, Bytes& out) {
    out.clear();
    if (text.size() % 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int a = nibble(text[i]), b = nibble(text[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<std::uint8_t>(a * 16 + b));
    }
    return true;
}

bool randomBytes(std::uint8_t* out, std::size_t n) {
    std::size_t done = 0;
    while (done < n) {
        const ssize_t got = ::getrandom(out + done, n - done, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        done += static_cast<std::size_t>(got);
    }
    return true;
}

std::optional<KeyPair> newKey(std::string& error) {
    auto pair = primechain::crypto::generateProtocolSignatureKeyPair(error);
    if (!pair) return std::nullopt;
    return KeyPair{pair->public_key, pair->private_key};
}

bool writeKeyFile(const std::string& path, const KeyPair& key, std::string& error) {
    Writer w;
    w.bytes(key.public_key);
    w.bytes(key.secret_key);
    Bytes data(kKeyMagic, kKeyMagic + 8);
    data.insert(data.end(), w.data().begin(), w.data().end());
    const Hash256 h = sha3(data);
    data.insert(data.end(), h.begin(), h.end());
    return writeNew(path, std::string(data.begin(), data.end()), 0600, error);
}

bool readKeyFile(const std::string& path, KeyPair& key, std::string& error) {
    std::string text;
    if (!readText(path, text, error)) return false;
    const Bytes data(text.begin(), text.end());
    if (data.size() < 8 + 32 || std::memcmp(data.data(), kKeyMagic, 8) != 0) {
        error = "corrupt key file " + path + ": bad header";
        return false;
    }
    const Bytes body(data.begin(), data.end() - 32);
    const Hash256 h = sha3(body);
    if (!std::equal(h.begin(), h.end(), data.end() - 32)) { error = "corrupt key file " + path + ": checksum mismatch"; return false; }
    const Bytes inner(body.begin() + 8, body.end());
    Reader r(inner, 64);
    if (!r.bytes(key.public_key, 1u << 16) || !r.bytes(key.secret_key, 1u << 16) || !r.done()) {
        error = "corrupt key file " + path + ": bad contents";
        return false;
    }
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && (st.st_mode & 077) != 0) {
        error = "key file " + path + " is readable by others (mode must be 0600)";
        return false;
    }
    return true;
}

std::string keyId(const Bytes& consensus_key) {
    const Hash256 h = sha3(consensus_key);
    return hex(Bytes(h.begin(), h.begin() + 8));
}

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

bool readConfig(const std::string& path, Config& out, std::string& error) {
    out = Config{};
    out.path = path;
    std::string text;
    if (!readText(path, text, error)) return false;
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
        } else return bad("unknown key '" + key + "'");
    }
    if (out.network_id.empty() || out.data_dir.empty() || out.genesis_path.empty() || !has_listen) {
        error = path + ": network, data_dir, genesis and listen are required";
        return false;
    }
    // Rule 5: never v1's ports, whatever the config says.
    auto v1 = [](std::uint16_t port) { return port >= 8339 && port <= 8341; };
    if (v1(out.listen.port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
    for (const auto& p : out.peers)
        if (v1(p.address.port)) { error = path + ": ports 8339-8341 belong to v1 and are refused"; return false; }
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
    if (!readText(path, text, error)) return false;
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
    return writeNew(path, text, 0644, error);
}

Policy policyFor(const GenesisFile& file) {
    Policy p;
    p.network_id = file.network_id;
    p.parameters = file.parameters;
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
    if (!readText(path, text, error)) return false;
    Bytes raw;
    std::string inner;
    if (!unhex(trim(text), raw) || !decode(raw, out, Limits{}, inner)) {
        error = "bad validator record in " + path + " " + inner;
        return false;
    }
    return true;
}

}  // namespace primechain::next::validator
