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

// T1b: a key file locked with a passphrase (scrypt N=2^15, r=8, p=1, as v1's wallet; AES-256-GCM):
// "PCNXKEY2" || bytes(public) || varint N, r, p || bytes(salt 16) || bytes(nonce 12) ||
// bytes(ciphertext of the secret key) || bytes(tag 16) || SHA3-256 of what precedes; mode 0600.
// The public key, the parameters and the salt are authenticated data, so none can be swapped.
bool writeLockedKeyFile(const std::string& path, const KeyPair& key, const std::string& passphrase, std::string& error);
bool isLockedKeyFile(const std::string& path);
// The public key of a plain or locked file, with no passphrase. Refuses a retired key (keys.hpp): it has no address.
bool readPublicKey(const std::string& path, Bytes& public_key, std::string& error);
// Reads a plain or a locked file; a locked file needs the passphrase ("wrong passphrase" if it fails).
bool readAnyKeyFile(const std::string& path, KeyPair& key, const std::string* passphrase, std::string& error);
// Replaces a file atomically (a temporary file in the same directory, fsync, rename).
bool replaceFile(const std::string& path, const std::string& data, unsigned mode, std::string& error);
std::optional<KeyPair> newKey(std::string& error);  // ML-DSA (the protocol signature algorithm)

// The key ID of a consensus key: the first 8 bytes of sha3 of the key, in hex (16 characters).
std::string keyId(const Bytes& consensus_key);

// Writes a new file (O_EXCL) with the given mode and fsyncs it; reads a whole file.
bool writeNewFile(const std::string& path, const std::string& data, unsigned mode, std::string& error);
bool readTextFile(const std::string& path, std::string& out, std::string& error);

}  // namespace primechain::next
