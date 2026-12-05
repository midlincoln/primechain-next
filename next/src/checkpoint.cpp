#include "primechain_next/checkpoint.hpp"

#include "primechain_next/codec.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"

#include <sstream>

namespace primechain::next {
namespace {

constexpr const char kDomain[] = "primechain-next-checkpoint-v1";
constexpr std::size_t kMaxKeyHex = 2 * 4096, kMaxSignatureHex = 2 * 8192, kMaxNetwork = 64;

bool hash256(const std::string& text, Hash256& out) {
    Bytes raw;
    if (text.size() != 64 || !unhex(text, raw) || raw.size() != 32) return false;
    std::copy(raw.begin(), raw.end(), out.begin());
    return true;
}

bool number(const std::string& text, std::uint64_t& out) {
    if (text.empty() || text.size() > 19) return false;
    for (char c : text)
        if (c < '0' || c > '9') return false;
    out = std::stoull(text);
    return true;
}

}  // namespace

Bytes checkpointSigningPayload(const Checkpoint& c) {
    Writer w;
    w.text(kDomain);
    w.text(c.network_id);
    w.varint(c.height);
    w.hash(c.block_hash);
    w.hash(c.state_root);
    w.varint(c.time);
    return w.data();
}

Address checkpointObserver(const Checkpoint& c) { return addressOfKey(c.public_key); }

std::string checkpointLine(const Checkpoint& c) {
    std::ostringstream o;
    o << "checkpoint v1 " << c.network_id << " " << c.height << " " << hex(c.block_hash) << " " << hex(c.state_root) << " " << c.time
      << " " << checkpointObserver(c) << " " << hex(c.public_key) << " " << hex(c.signature);
    return o.str();
}

bool parseCheckpointLine(const std::string& line, Checkpoint& out, std::string& error) {
    std::istringstream in(line);
    std::string tag, version, network, height, block, root, time, observer, key, sig, extra;
    in >> tag >> version >> network >> height >> block >> root >> time >> observer >> key >> sig;
    if (tag != "checkpoint" || version != "v1") { error = "not a v1 checkpoint line"; return false; }
    if (sig.empty() || (in >> extra)) { error = "a checkpoint line has 10 fields"; return false; }
    Checkpoint c;
    if (network.empty() || network.size() > kMaxNetwork) { error = "bad network"; return false; }
    c.network_id = network;
    if (!number(height, c.height) || !number(time, c.time)) { error = "bad height or time"; return false; }
    if (!hash256(block, c.block_hash) || !hash256(root, c.state_root)) { error = "bad block hash or state root"; return false; }
    if (key.size() > kMaxKeyHex || sig.size() > kMaxSignatureHex || !unhex(key, c.public_key) || !unhex(sig, c.signature)) {
        error = "bad key or signature";
        return false;
    }
    if (checkpointObserver(c) != observer) { error = "the observer address is not the key's"; return false; }
    out = std::move(c);
    return true;
}

bool verifyCheckpoint(const Checkpoint& c) { return verifyWithKey(c.public_key, checkpointSigningPayload(c), c.signature); }

}  // namespace primechain::next
