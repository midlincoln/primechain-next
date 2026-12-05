#pragma once
// T1b: signed observer checkpoints (next-plan.md, "Observers and recovery"; validator-program.md,
// "Observer checkpoints"). An observer is a follower run by a known, independent party with its own key
// (`observer_key`). Every `checkpoint_every` blocks it signs what it verified: the height, the block hash
// and the state root. No protocol change: validators and blocks are untouched; anyone compares observers'
// checkpoints with each other and with their own follower (`primechain-next-explorer checkpoint`).
//
// One checkpoint is one text line:
//   checkpoint v1 NETWORK HEIGHT BLOCK_HASH STATE_ROOT TIME OBSERVER PUBLIC_KEY SIGNATURE
// (hashes, key and signature in hex; TIME: the observer's local unix time when it signed, not chain data;
// OBSERVER: the address of the key, checked against it). The signature covers checkpointSigningPayload.
#include "primechain_next/model.hpp"

#include <optional>
#include <string>

namespace primechain::next {

struct Checkpoint {
    std::string network_id;
    std::uint64_t height{0};
    Hash256 block_hash{};
    Hash256 state_root{};
    std::uint64_t time{0};
    Bytes public_key;  // the observer's key (hybrid or plain ML-DSA)
    Bytes signature;
    bool operator==(const Checkpoint&) const = default;
};

// "primechain-next-checkpoint-v1", then network, height, block hash, state root and time (canonical codec).
Bytes checkpointSigningPayload(const Checkpoint& c);
Address checkpointObserver(const Checkpoint& c);
std::string checkpointLine(const Checkpoint& c);  // without the newline
// Parses a line (bounded sizes; the observer field must be the key's address). Does not check the signature.
bool parseCheckpointLine(const std::string& line, Checkpoint& out, std::string& error);
bool verifyCheckpoint(const Checkpoint& c);  // the signature, by the key in the line

}  // namespace primechain::next
