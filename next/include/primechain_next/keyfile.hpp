#pragma once
// A3.2 N3: key files and small helpers shared by the three programs (rule 3): the validator, the
// reference miner and the wallet. Moved here from the validator program (N2) so that a miner or
// wallet links only the shared library.
#include "primechain_next/codec.hpp"

#include <optional>
#include <string>

namespace primechain::next {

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
std::optional<KeyPair> newKey(std::string& error);  // ML-DSA (the protocol signature algorithm)

// The key ID of a consensus key: the first 8 bytes of sha3 of the key, in hex (16 characters).
std::string keyId(const Bytes& consensus_key);

// Writes a new file (O_EXCL) with the given mode and fsyncs it; reads a whole file.
bool writeNewFile(const std::string& path, const std::string& data, unsigned mode, std::string& error);
bool readTextFile(const std::string& path, std::string& out, std::string& error);

}  // namespace primechain::next
