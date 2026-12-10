#include "primechain_next/crypto.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string_view>

#include <openssl/evp.h>
#include <openssl/rand.h>

extern "C" {
#include "mldsa_native.h"
}

// mldsa-native draws its randomness (key generation, hedged signing) from this function.
extern "C" int randombytes(std::uint8_t* out, std::size_t outlen) {
    return RAND_bytes(out, static_cast<int>(outlen)) == 1 ? 0 : -1;
}

namespace primechain::crypto {
namespace {
constexpr std::string_view kAddressPrefix = "pcpq1_";
}

Hash256 sha3_256(const std::vector<std::uint8_t>& bytes) {
    Hash256 out{};
    unsigned int size = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr ||
        EVP_DigestInit_ex(context, EVP_sha3_256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, bytes.data(), bytes.size()) != 1 ||
        EVP_DigestFinal_ex(context, out.data(), &size) != 1 ||
        size != out.size()) {
        if (context != nullptr) EVP_MD_CTX_free(context);
        throw std::runtime_error("SHA3-256 digest failure");
    }
    EVP_MD_CTX_free(context);
    return out;
}

std::string toHex(const Hash256& hash) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::uint8_t byte : hash) out << std::setw(2) << static_cast<unsigned int>(byte);
    return out.str();
}

std::optional<SignatureKeyPair> generateProtocolSignatureKeyPair(std::string& error) {
    SignatureKeyPair pair;
    pair.private_key.resize(MLDSA65_SECRETKEYBYTES);
    pair.public_key.resize(MLDSA65_PUBLICKEYBYTES);
    if (MLD_API_NAMESPACE(keypair)(pair.public_key.data(), pair.private_key.data()) != 0) {
        error = "ML-DSA-65 key generation failed";
        return std::nullopt;
    }
    return pair;
}

std::optional<Bytes> signProtocolMessage(const Bytes& private_key, const Bytes& message, std::string& error) {
    if (private_key.size() != MLDSA65_SECRETKEYBYTES) {
        error = "invalid ML-DSA-65 private key size";
        return std::nullopt;
    }
    Bytes signature(MLDSA65_BYTES);
    std::size_t signature_size = 0;
    if (MLD_API_NAMESPACE(signature)(signature.data(), &signature_size,
            message.data(), message.size(), nullptr, 0, private_key.data()) != 0) {
        error = "ML-DSA-65 signing failed";
        return std::nullopt;
    }
    signature.resize(signature_size);
    return signature;
}

bool verifyProtocolMessageSignature(const Bytes& public_key, const Bytes& message, const Bytes& signature,
                                    std::string& error) {
    if (public_key.size() != MLDSA65_PUBLICKEYBYTES || signature.size() != MLDSA65_BYTES) {
        error = "invalid ML-DSA-65 public key or signature size";
        return false;
    }
    if (MLD_API_NAMESPACE(verify)(signature.data(), signature.size(),
            message.data(), message.size(), nullptr, 0, public_key.data()) != 0) {
        error = "invalid ML-DSA-65 signature";
        return false;
    }
    return true;
}

Address addressFromProtocolPublicKey(const Bytes& public_key) {
    return std::string(kAddressPrefix) + toHex(sha3_256(public_key)).substr(0, 40);
}

bool isProtocolSignatureAddress(const Address& address) {
    if (address.size() != kAddressPrefix.size() + 40 || address.compare(0, kAddressPrefix.size(), kAddressPrefix) != 0)
        return false;
    return std::all_of(address.begin() + static_cast<std::ptrdiff_t>(kAddressPrefix.size()), address.end(),
                       [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); });
}

} // namespace primechain::crypto
