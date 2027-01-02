// A3.2 N3: key files and helpers shared by the validator, miner and wallet. See keyfile.hpp.
#include "primechain_next/keyfile.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <fcntl.h>
#include <memory>
#include <fstream>
#include <sstream>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace primechain::next {

namespace {
constexpr char kKeyMagic[8] = {'P', 'C', 'N', 'X', 'K', 'E', 'Y', '1'};
constexpr char kLockedMagic[8] = {'P', 'C', 'N', 'X', 'K', 'E', 'Y', '2'};
constexpr std::uint64_t kScryptN = 32768, kScryptR = 8, kScryptP = 1, kScryptMaxMemory = 64ull << 20;

bool scryptKey(const std::string& passphrase, const Bytes& salt, std::uint64_t n, std::uint64_t r, std::uint64_t p,
               Bytes& key) {
    key.assign(32, 0);
    return EVP_PBE_scrypt(passphrase.data(), passphrase.size(), salt.data(), salt.size(), n, r, p, kScryptMaxMemory,
                          key.data(), key.size()) == 1;
}

// The authenticated data: everything in the file before the ciphertext.
Bytes lockedHeader(const Bytes& public_key, std::uint64_t n, std::uint64_t r, std::uint64_t p, const Bytes& salt,
                   const Bytes& nonce) {
    Writer w;
    w.bytes(public_key);
    w.varint(n);
    w.varint(r);
    w.varint(p);
    w.bytes(salt);
    w.bytes(nonce);
    Bytes out(kLockedMagic, kLockedMagic + 8);
    out.insert(out.end(), w.data().begin(), w.data().end());
    return out;
}

using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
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

bool replaceFile(const std::string& path, const std::string& data, unsigned mode, std::string& error) {
    const std::string tmp = path + ".tmp";
    ::unlink(tmp.c_str());
    if (!writeNewFile(tmp, data, mode, error)) return false;
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        error = "rename " + tmp + ": " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool writeLockedKeyFile(const std::string& path, const KeyPair& key, const std::string& passphrase, std::string& error) {
    if (passphrase.empty()) { error = "an empty passphrase"; return false; }
    Bytes salt(16), nonce(12), aes;
    if (!randomBytes(salt.data(), salt.size()) || !randomBytes(nonce.data(), nonce.size())) {
        error = "no secure random bytes";
        return false;
    }
    if (!scryptKey(passphrase, salt, kScryptN, kScryptR, kScryptP, aes)) { error = "scrypt failed"; return false; }
    const Bytes header = lockedHeader(key.public_key, kScryptN, kScryptR, kScryptP, salt, nonce);
    Bytes cipher(key.secret_key.size() + 16), tag(16);
    int len = 0, total = 0;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    const bool ok = ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
                    EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, aes.data(), nonce.data()) == 1 &&
                    EVP_EncryptUpdate(ctx.get(), nullptr, &len, header.data(), static_cast<int>(header.size())) == 1 &&
                    EVP_EncryptUpdate(ctx.get(), cipher.data(), &len, key.secret_key.data(),
                                      static_cast<int>(key.secret_key.size())) == 1 &&
                    (total = len, EVP_EncryptFinal_ex(ctx.get(), cipher.data() + total, &len) == 1) &&
                    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1;
    OPENSSL_cleanse(aes.data(), aes.size());
    if (!ok) { error = "encryption failed"; return false; }
    cipher.resize(static_cast<std::size_t>(total + len));
    Writer w;
    w.bytes(cipher);
    w.bytes(tag);
    Bytes data = header;
    data.insert(data.end(), w.data().begin(), w.data().end());
    const Hash256 h = sha3(data);
    data.insert(data.end(), h.begin(), h.end());
    return writeNewFile(path, std::string(data.begin(), data.end()), 0600, error);
}

bool isLockedKeyFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    char magic[8] = {};
    return in.read(magic, 8) && std::memcmp(magic, kLockedMagic, 8) == 0;
}

bool readPublicKey(const std::string& path, Bytes& public_key, std::string& error) {
    if (!isLockedKeyFile(path)) {
        KeyPair k;
        if (!readKeyFile(path, k, error)) return false;
        public_key = k.public_key;
        OPENSSL_cleanse(k.secret_key.data(), k.secret_key.size());
        if (isRetiredHybridKey(public_key)) { error = path + ": " + kRetiredKeyText; return false; }
        return true;
    }
    std::string text;
    if (!readTextFile(path, text, error)) return false;
    const Bytes data(text.begin(), text.end());
    if (data.size() < 8 + 32) { error = "corrupt key file " + path; return false; }
    const Bytes body(data.begin(), data.end() - 32);
    const Hash256 h = sha3(body);
    if (!std::equal(h.begin(), h.end(), data.end() - 32)) { error = "corrupt key file " + path + ": checksum mismatch"; return false; }
    const Bytes inner(body.begin() + 8, body.end());
    Reader r(inner, 64);
    if (!r.bytes(public_key, 1u << 16)) { error = "corrupt key file " + path; return false; }
    if (isRetiredHybridKey(public_key)) { error = path + ": " + kRetiredKeyText; return false; }
    return true;
}

bool readAnyKeyFile(const std::string& path, KeyPair& key, const std::string* passphrase, std::string& error) {
    if (!isLockedKeyFile(path)) return readKeyFile(path, key, error);
    if (!passphrase) { error = "key file " + path + " is locked: a passphrase is needed"; return false; }
    std::string text;
    if (!readTextFile(path, text, error)) return false;
    const Bytes data(text.begin(), text.end());
    if (data.size() < 8 + 32) { error = "corrupt key file " + path; return false; }
    const Bytes body(data.begin(), data.end() - 32);
    const Hash256 h = sha3(body);
    if (!std::equal(h.begin(), h.end(), data.end() - 32)) { error = "corrupt key file " + path + ": checksum mismatch"; return false; }
    const Bytes inner(body.begin() + 8, body.end());
    Reader r(inner, 64);
    Bytes pub, salt, nonce, cipher, tag;
    std::uint64_t n = 0, rr = 0, p = 0;
    if (!r.bytes(pub, 1u << 16) || !r.varint(n) || !r.varint(rr) || !r.varint(p) || !r.bytes(salt, 64) ||
        !r.bytes(nonce, 12) || !r.bytes(cipher, 1u << 16) || !r.bytes(tag, 16) || !r.done() || nonce.size() != 12 ||
        tag.size() != 16 || n > (1u << 20) || rr > 32 || p > 16) {
        error = "corrupt key file " + path + ": bad contents";
        return false;
    }
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && (st.st_mode & 077) != 0) {
        error = "key file " + path + " is readable by others (mode must be 0600)";
        return false;
    }
    Bytes aes;
    if (!scryptKey(*passphrase, salt, n, rr, p, aes)) { error = "scrypt failed"; return false; }
    const Bytes header = lockedHeader(pub, n, rr, p, salt, nonce);
    Bytes plain(cipher.size() + 16);
    int len = 0, total = 0;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    const bool ok = ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
                    EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, aes.data(), nonce.data()) == 1 &&
                    EVP_DecryptUpdate(ctx.get(), nullptr, &len, header.data(), static_cast<int>(header.size())) == 1 &&
                    EVP_DecryptUpdate(ctx.get(), plain.data(), &len, cipher.data(), static_cast<int>(cipher.size())) == 1 &&
                    (total = len, EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) == 1) &&
                    EVP_DecryptFinal_ex(ctx.get(), plain.data() + total, &len) == 1;
    OPENSSL_cleanse(aes.data(), aes.size());
    if (!ok) {
        OPENSSL_cleanse(plain.data(), plain.size());
        error = "wrong passphrase (or a damaged key file)";
        return false;
    }
    plain.resize(static_cast<std::size_t>(total + len));
    key.public_key = pub;
    key.secret_key = std::move(plain);
    return true;
}

std::string keyId(const Bytes& consensus_key) {
    const Hash256 h = sha3(consensus_key);
    return hex(Bytes(h.begin(), h.begin() + 8));
}

}  // namespace primechain::next
