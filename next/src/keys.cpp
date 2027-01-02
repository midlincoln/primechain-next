#include "primechain_next/keys.hpp"

#include "mldsa_native.h"
#include "primechain_next/crypto.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace primechain::next {
namespace {

constexpr const char* kWords[2048] = {
#include "bip39_english.inc"
};

constexpr const char kMldsaLabel[] = "primechain-next-key-mldsa87-v1";
constexpr const char kEd448Label[] = "primechain-next-key-ed448-v1";
constexpr std::size_t kEdKey = 57, kEdSig = 114;  // Ed448 (RFC 8032)
constexpr const char kSignDomain[] = "primechain-next-hybrid-v2";
constexpr std::size_t kMlPk = MLDSA87_PUBLICKEYBYTES, kMlSk = MLDSA87_SECRETKEYBYTES, kMlSig = MLDSA87_BYTES;
static_assert(kHybridPublicKeyBytes == 1 + kMlPk + kEdKey && kHybridSignatureBytes == 1 + kMlSig + kEdSig);

// Wipes a buffer of secret material on scope exit.
struct Wipe {
    Bytes& b;
    ~Wipe() { if (!b.empty()) OPENSSL_cleanse(b.data(), b.size()); }
};

Bytes labelled(const char* label, const std::uint8_t* seed) {
    Bytes in(label, label + std::strlen(label));
    in.insert(in.end(), seed, seed + 32);
    const Hash256 h = sha3(in);
    OPENSSL_cleanse(in.data(), in.size());
    return Bytes(h.begin(), h.end());
}

Bytes domainMessage(const Bytes& message) {
    Bytes m(kSignDomain, kSignDomain + std::strlen(kSignDomain));
    m.insert(m.end(), message.begin(), message.end());
    return m;
}

bool mldsaFromSeed(const Bytes& ml_seed, Bytes& pk, Bytes& sk) {
    pk.assign(kMlPk, 0);
    sk.assign(kMlSk, 0);
    return MLD_API_NAMESPACE(keypair_internal)(pk.data(), sk.data(), ml_seed.data()) == 0;
}

// Hedged signing with an empty context, as crypto.cpp does for the plain keys.
std::optional<Bytes> mldsaSign(const Bytes& sk, const Bytes& msg) {
    Bytes sig(kMlSig, 0);
    std::size_t n = 0;
    if (sk.size() != kMlSk || MLD_API_NAMESPACE(signature)(sig.data(), &n, msg.data(), msg.size(), nullptr, 0, sk.data()) != 0 ||
        n != kMlSig) return std::nullopt;
    return sig;
}

bool mldsaVerify(const Bytes& pk, const Bytes& msg, const Bytes& sig) {
    return pk.size() == kMlPk && sig.size() == kMlSig &&
           MLD_API_NAMESPACE(verify)(sig.data(), sig.size(), msg.data(), msg.size(), nullptr, 0, pk.data()) == 0;
}

// The Ed448 private key: 57 bytes of SHAKE256(label || seed).
Bytes ed448Private(const std::uint8_t* seed) {
    Bytes in(kEd448Label, kEd448Label + std::strlen(kEd448Label));
    in.insert(in.end(), seed, seed + 32);
    Bytes out(kEdKey, 0);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    const bool ok = ctx && EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx.get(), in.data(), in.size()) == 1 && EVP_DigestFinalXOF(ctx.get(), out.data(), out.size()) == 1;
    OPENSSL_cleanse(in.data(), in.size());
    if (!ok) out.clear();
    return out;
}

using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

bool ed448PublicFromPrivate(const Bytes& priv, Bytes& pk) {
    if (priv.size() != kEdKey) return false;
    PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, nullptr, priv.data(), priv.size()), EVP_PKEY_free);
    if (!key) return false;
    pk.assign(kEdKey, 0);
    std::size_t n = pk.size();
    return EVP_PKEY_get_raw_public_key(key.get(), pk.data(), &n) > 0 && n == kEdKey;
}

std::optional<Bytes> ed448Sign(const Bytes& priv, const Bytes& msg) {
    if (priv.size() != kEdKey) return std::nullopt;
    PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, nullptr, priv.data(), priv.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) return std::nullopt;
    Bytes sig(kEdSig, 0);
    std::size_t n = sig.size();
    if (EVP_DigestSign(ctx.get(), sig.data(), &n, msg.data(), msg.size()) != 1 || n != kEdSig) return std::nullopt;
    return sig;
}

bool ed448Verify(const Bytes& pk, const Bytes& msg, const Bytes& sig) {
    if (pk.size() != kEdKey || sig.size() != kEdSig) return false;
    PKey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, nullptr, pk.data(), pk.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

bool sha256(const std::uint8_t* data, std::size_t n, std::uint8_t out[32]) {
    unsigned int len = 0;
    return EVP_Digest(data, n, out, &len, EVP_sha256(), nullptr) == 1 && len == 32;
}

}  // namespace

bool isHybridPublicKey(const Bytes& k) { return k.size() == kHybridPublicKeyBytes && k[0] == kHybridTag; }
bool isHybridSecretKey(const Bytes& k) { return k.size() == kHybridSecretKeyBytes && k[0] == kHybridTag; }

const char* const kRetiredKeyText =
    "the key is of the retired kind (ML-DSA-65 with Ed448, pchy2_ addresses); "
    "`primechain-next-wallet renew-key --key OLD --out NEW` makes the new one from the same 24 words";
bool isRetiredHybridKey(const Bytes& k) { return (k.size() == 1 + 1952 + 57 || k.size() == kHybridSecretKeyBytes) && k[0] == 0x04; }

std::optional<SigningKey> hybridKeyFromSeed(const Seed& seed, std::string& error) {
    Bytes ml_seed = labelled(kMldsaLabel, seed.data()), ed_priv = ed448Private(seed.data());
    Wipe w1{ml_seed}, w2{ed_priv};
    Bytes ml_pk, ml_sk, ed_pk;
    Wipe w3{ml_sk};
    if (!mldsaFromSeed(ml_seed, ml_pk, ml_sk)) { error = "ML-DSA-87 key derivation failed"; return std::nullopt; }
    if (!ed448PublicFromPrivate(ed_priv, ed_pk)) { error = "Ed448 key derivation failed"; return std::nullopt; }
    SigningKey key;
    key.public_key.reserve(kHybridPublicKeyBytes);
    key.public_key.push_back(kHybridTag);
    key.public_key.insert(key.public_key.end(), ml_pk.begin(), ml_pk.end());
    key.public_key.insert(key.public_key.end(), ed_pk.begin(), ed_pk.end());
    key.secret_key.push_back(kHybridTag);
    key.secret_key.insert(key.secret_key.end(), seed.begin(), seed.end());
    return key;
}

Address addressOfKey(const Bytes& public_key) {
    if (isHybridPublicKey(public_key)) {
        const Hash256 h = sha3(public_key);
        return kHybridAddressPrefix + hex(h).substr(0, 40);
    }
    return primechain::crypto::addressFromProtocolPublicKey(public_key);
}

bool isHybridAddress(const Address& a) {
    if (a.size() != 6 + 40 || a.compare(0, 6, kHybridAddressPrefix) != 0) return false;
    return std::all_of(a.begin() + 6, a.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

bool isUserAddress(const Address& a) { return primechain::crypto::isProtocolSignatureAddress(a) || isHybridAddress(a); }

std::optional<Bytes> signWithKey(const Bytes& secret_key, const Bytes& message, std::string& error) {
    if (isRetiredHybridKey(secret_key)) { error = kRetiredKeyText; return std::nullopt; }
    if (!isHybridSecretKey(secret_key)) return primechain::crypto::signProtocolMessage(secret_key, message, error);
    Bytes ml_seed = labelled(kMldsaLabel, secret_key.data() + 1), ed_priv = ed448Private(secret_key.data() + 1);
    Wipe w1{ml_seed}, w2{ed_priv};
    Bytes ml_pk, ml_sk;
    Wipe w3{ml_sk};
    if (!mldsaFromSeed(ml_seed, ml_pk, ml_sk)) { error = "ML-DSA-87 key derivation failed"; return std::nullopt; }
    const Bytes m = domainMessage(message);
    const auto ml_sig = mldsaSign(ml_sk, m);
    if (!ml_sig) { error = "ML-DSA-87 signing failed"; return std::nullopt; }
    auto ed_sig = ed448Sign(ed_priv, m);
    if (!ed_sig) { error = "Ed448 signing failed"; return std::nullopt; }
    Bytes sig;
    sig.reserve(kHybridSignatureBytes);
    sig.push_back(kHybridTag);
    sig.insert(sig.end(), ml_sig->begin(), ml_sig->end());
    sig.insert(sig.end(), ed_sig->begin(), ed_sig->end());
    return sig;
}

bool verifyWithKey(const Bytes& public_key, const Bytes& message, const Bytes& signature) {
    std::string ignored;
    if (!isHybridPublicKey(public_key)) {
        return primechain::crypto::verifyProtocolMessageSignature(public_key, message, signature, ignored);
    }
    if (signature.size() != kHybridSignatureBytes || signature[0] != kHybridTag) return false;
    const Bytes m = domainMessage(message);
    const Bytes ml_pk(public_key.begin() + 1, public_key.begin() + 1 + kMlPk);
    const Bytes ed_pk(public_key.begin() + 1 + kMlPk, public_key.end());
    const Bytes ml_sig(signature.begin() + 1, signature.begin() + 1 + kMlSig);
    const Bytes ed_sig(signature.begin() + 1 + kMlSig, signature.end());
    return mldsaVerify(ml_pk, m, ml_sig) && ed448Verify(ed_pk, m, ed_sig);
}

std::vector<std::string> seedToWords(const Seed& seed) {
    std::uint8_t check[32];
    if (!sha256(seed.data(), seed.size(), check)) return {};
    // 264 bits: the seed then the first checksum byte, read as 24 groups of 11 bits.
    std::uint8_t bits[33];
    std::memcpy(bits, seed.data(), 32);
    bits[32] = check[0];
    std::vector<std::string> words;
    for (int i = 0; i < 24; ++i) {
        unsigned v = 0;
        for (int b = 0; b < 11; ++b) {
            const int pos = i * 11 + b;
            v = (v << 1) | ((bits[pos / 8] >> (7 - pos % 8)) & 1u);
        }
        words.emplace_back(kWords[v]);
    }
    OPENSSL_cleanse(bits, sizeof bits);
    return words;
}

bool wordsToSeed(const std::vector<std::string>& words, Seed& seed, std::string& error) {
    if (words.size() != 24) { error = "expected 24 words, got " + std::to_string(words.size()); return false; }
    std::uint8_t bits[33] = {};
    for (std::size_t i = 0; i < 24; ++i) {
        std::string w = words[i];
        std::transform(w.begin(), w.end(), w.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        const auto it = std::lower_bound(std::begin(kWords), std::end(kWords), w,
                                         [](const char* a, const std::string& b) { return std::strcmp(a, b.c_str()) < 0; });
        if (it == std::end(kWords) || w != *it) { error = "word " + std::to_string(i + 1) + " is not in the word list"; return false; }
        const unsigned v = static_cast<unsigned>(it - std::begin(kWords));
        for (int b = 0; b < 11; ++b) {
            const int pos = static_cast<int>(i) * 11 + b;
            if ((v >> (10 - b)) & 1u) bits[pos / 8] |= static_cast<std::uint8_t>(1u << (7 - pos % 8));
        }
    }
    std::uint8_t check[32];
    if (!sha256(bits, 32, check) || check[0] != bits[32]) {
        OPENSSL_cleanse(bits, sizeof bits);
        error = "the words' checksum does not match (a word is wrong or out of order)";
        return false;
    }
    std::memcpy(seed.data(), bits, 32);
    OPENSSL_cleanse(bits, sizeof bits);
    return true;
}

bool randomSeed(Seed& seed) { return randomBytes(seed.data(), seed.size()); }

}  // namespace primechain::next
