#pragma once
// T1b: hybrid keys from 24 backup words (next-plan.md, "Security", items 2 and 4; t1b-commands.md,
// "Keys and safety").
//
// One 32-byte seed, written as 24 BIP-39 English words, derives two keys in one standard way:
//   ML-DSA-87 seed  = SHA3-256("primechain-next-key-mldsa87-v1" || seed)          (FIPS 204 KeyGen_internal)
//   Ed448 key       = SHAKE256("primechain-next-key-ed448-v1" || seed), 57 bytes  (RFC 8032 private key)
// Formats (tag 0x05 marks hybrid):
//   public key  = 0x05 || ML-DSA-87 public key (2592) || Ed448 public key (57)   = 2650 bytes
//   secret key  = 0x05 || seed (32)                                              = 33 bytes
//   signature   = 0x05 || ML-DSA-87 signature (4627) || Ed448 signature (114)   = 4742 bytes
//   address     = "pchy3_" || first 40 hex of SHA3-256(public key)
// Retired, and refused everywhere: tag 0x03, pchy1_ (Ed25519, until 2026-12-05; no network used it) and tag
// 0x04, pchy2_ (ML-DSA-65, testnets up to 9; docs/signature-level.md). The 24 words of a retired key still
// stand for the same seed, and give its owner a new key and a new address.
// Ed448 is RFC 8032 "pure" Ed448 with an empty context (OpenSSL); the domain is in the message.
// Both halves sign "primechain-next-hybrid-v2" || message (v1 under tag 0x04: a seed has the same Ed448 key
// under both tags, so the two must not sign the same bytes). A hybrid signature is valid only if both halves
// verify. Plain ML-DSA-65 keys (pcpq1_ addresses: A3.2 keys, addresses from v1) stay valid
// everywhere and are handled by the shared v1 functions unchanged.
#include "primechain_next/model.hpp"

#include <array>
#include <optional>
#include <string>
#include <vector>

namespace primechain::next {

constexpr std::uint8_t kHybridTag = 0x05;
constexpr std::size_t kHybridPublicKeyBytes = 1 + 2592 + 57;
constexpr std::size_t kHybridSecretKeyBytes = 1 + 32;
constexpr std::size_t kHybridSignatureBytes = 1 + 4627 + 114;
constexpr const char kHybridAddressPrefix[] = "pchy3_";

using Seed = std::array<std::uint8_t, 32>;

struct SigningKey {
    Bytes public_key;
    Bytes secret_key;
};

// The hybrid key of a seed; deterministic (same seed, same key, on any machine).
std::optional<SigningKey> hybridKeyFromSeed(const Seed& seed, std::string& error);

bool isHybridPublicKey(const Bytes& public_key);
bool isHybridSecretKey(const Bytes& secret_key);

// A public or secret key of the retired tag 0x04. Such a key has no address here, so a program that reads a
// key file must stop and say so rather than show one.
bool isRetiredHybridKey(const Bytes& key);
extern const char* const kRetiredKeyText;

// Any protocol key, hybrid or plain ML-DSA-65.
Address addressOfKey(const Bytes& public_key);
bool isUserAddress(const Address& address);  // pchy3_ or pcpq1_
bool isHybridAddress(const Address& address);
std::optional<Bytes> signWithKey(const Bytes& secret_key, const Bytes& message, std::string& error);
bool verifyWithKey(const Bytes& public_key, const Bytes& message, const Bytes& signature);

// 24 words <-> 32-byte seed (BIP-39 encoding: 256 bits plus an 8-bit SHA-256 checksum). The words
// stand for the seed itself; no BIP-39 passphrase and no PBKDF2 stretching.
std::vector<std::string> seedToWords(const Seed& seed);
bool wordsToSeed(const std::vector<std::string>& words, Seed& seed, std::string& error);
bool randomSeed(Seed& seed);

}  // namespace primechain::next
