#pragma once

// The cryptographic primitives Next uses: SHA3-256 and ML-DSA-65 signatures (mldsa-native), with the
// pcpq1_ address of a public key. Taken unchanged from the v1-era library (src/crypto), keeping only
// what Next calls, so that Next builds without any v1 code. The hybrid ML-DSA + Ed448 keys are built
// on top of these in keys.cpp.

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace primechain {

using Hash256 = std::array<std::uint8_t, 32>;
using Address = std::string;

namespace crypto {

using Bytes = std::vector<std::uint8_t>;

struct SignatureKeyPair {
    Bytes private_key;
    Bytes public_key;
};

Hash256 sha3_256(const std::vector<std::uint8_t>& bytes);
std::string toHex(const Hash256& hash);

// ML-DSA-65 (FIPS 204), hedged signing, empty context.
std::optional<SignatureKeyPair> generateProtocolSignatureKeyPair(std::string& error);
std::optional<Bytes> signProtocolMessage(const Bytes& private_key, const Bytes& message, std::string& error);
bool verifyProtocolMessageSignature(const Bytes& public_key, const Bytes& message, const Bytes& signature,
                                    std::string& error);
// "pcpq1_" + the first 40 hex characters of SHA3-256(public key).
Address addressFromProtocolPublicKey(const Bytes& public_key);
bool isProtocolSignatureAddress(const Address& address);

} // namespace crypto
} // namespace primechain
