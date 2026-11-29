// A3.2 N3: key files and helpers shared by the validator, miner and wallet. See keyfile.hpp.
#include "primechain_next/keyfile.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace primechain::next {

namespace {
constexpr char kKeyMagic[8] = {'P', 'C', 'N', 'X', 'K', 'E', 'Y', '1'};
}  // namespace

bool readTextFile(const std::string& path, std::string& out, std::string& error) {
    std::ifstream in(path);
    if (!in) { error = "cannot read " + path + ": " + std::strerror(errno); return false; }
    std::stringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool writeNewFile(const std::string& path, const std::string& data, unsigned mode, std::string& error) {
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
    return writeNewFile(path, std::string(data.begin(), data.end()), 0600, error);
}

bool readKeyFile(const std::string& path, KeyPair& key, std::string& error) {
    std::string text;
    if (!readTextFile(path, text, error)) return false;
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

}  // namespace primechain::next
