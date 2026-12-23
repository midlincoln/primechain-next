// Consensus messages and their canonical encodings (shared library, A3.2 rule 3). Moved here from
// consensus.cpp unchanged (A3.2 N1), with the decoders the wire format needs.
#include "primechain_next/consensus_messages.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/codec.hpp"
#include "primechain_next/merkle.hpp"

#include <stdexcept>

namespace primechain::next::consensus {

namespace {

void writeInstance(Writer& w, const InstanceId& id, std::uint64_t round) {
    w.varint(id.h);
    w.varint(id.k);
    w.varint(round);
}

constexpr const char* kCertificateTag = "primechain-next/consensus-certificate";
constexpr const char* kValueTag = "primechain-next/consensus-value";

}  // namespace

Crypto mldsa() {
    return {[](const Bytes& secret, const Bytes& payload) {
                std::string error;
                auto signature = signWithKey(secret, payload, error);
                if (!signature) throw std::runtime_error("consensus signing failed: " + error);
                return *signature;
            },
            [](const Bytes& key, const Bytes& payload, const Bytes& signature) {
                return verifyWithKey(key, payload, signature);
            }};
}

Crypto fastMock() {
    auto tag = [](const Bytes& key, const Bytes& payload) {
        Writer w;
        w.text("mock-signature");
        w.bytes(key);
        w.bytes(payload);
        const Hash256 h = sha3(w.data());
        return Bytes(h.begin(), h.end());
    };
    return {[tag](const Bytes& secret, const Bytes& payload) { return tag(secret, payload); },  // secret == public
            [tag](const Bytes& key, const Bytes& payload, const Bytes& signature) { return tag(key, payload) == signature; }};
}

Bytes encode(const Certificate& c) {
    Writer w;
    w.text(kCertificateTag);
    writeInstance(w, c.id, c.round);
    w.hash(c.value);
    w.bytes(Bytes(c.signers.begin(), c.signers.end()));
    w.varint(c.signatures.size());
    for (const auto& s : c.signatures) w.bytes(s);
    return w.data();
}

Bytes encode(const Value& v) {
    Writer w;
    w.text(kValueTag);
    w.u8(static_cast<std::uint8_t>(v.kind));
    if (v.kind == Value::Kind::Range) {
        w.bytes(primechain::next::encode(v.range));
    } else if (v.kind == Value::Kind::RingBatch) {  // B3.6: the batch, then the works it names (B3.8: their hashes)
        w.bytes(primechain::next::encode(v.ring.batch));
        const auto hashes = attachedWorkHashes(v);
        w.varint(hashes.size());
        for (const auto& h : hashes) w.hash(h);
    } else {
        w.bytes(primechain::next::encode(v.prime));
        w.varint(v.contents.transfers.size());
        for (const auto& t : v.contents.transfers) w.bytes(primechain::next::encode(t));
        w.varint(v.contents.governance.size());
        for (const auto& g : v.contents.governance) w.bytes(primechain::next::encode(g));
        // B3.4: ring commits and payee changes are main-block transactions; reveals ride in ring
        // batches (B3.6).
        w.varint(v.contents.ring_commits.size());
        for (const auto& c : v.contents.ring_commits) w.bytes(primechain::next::encode(c));
        w.varint(v.contents.ring_payees.size());
        for (const auto& p : v.contents.ring_payees) w.bytes(primechain::next::encode(p));
        w.hash(v.contents.header_hash);  // the certificate binds the sealed block header (F7)
        if (!v.contents.notes.empty()) {  // M2: a marker byte 2 (never a previous-certificate flag), only with notes
            w.u8(2);
            w.varint(v.contents.notes.size());
            for (const auto& n : v.contents.notes) w.bytes(primechain::next::encode(n));
        }
        if (!v.contents.banks.empty()) {  // M3: marker byte 3, only with bank transactions
            w.u8(3);
            w.varint(v.contents.banks.size());
            for (const auto& b : v.contents.banks) w.bytes(primechain::next::encode(b));
        }
        if (!v.contents.refused.empty()) {  // bank drill fix 1: marker byte 4, only with refusals
            w.u8(4);
            w.bytes(encodeRefusals(v.contents.refused));
        }
        if (!v.contents.puzzles.empty()) {  // puzzles part 1: marker byte 5, only with puzzle transactions
            w.u8(5);
            w.varint(v.contents.puzzles.size());
            for (const auto& z : v.contents.puzzles) w.bytes(primechain::next::encode(z));
        }
        if (!v.contents.cash.empty()) {  // cash step 3: marker byte 6. The proofs are not hashed: each spend
            w.u8(6);                     // names its proof's hash, and the wire carries the proofs after the value.
            w.varint(v.contents.cash.size());
            for (const auto& c : v.contents.cash) w.bytes(primechain::next::encode(c));
        }
    }
    w.u8(v.previous ? 1 : 0);
    if (v.previous) w.bytes(encode(*v.previous));
    return w.data();
}

Hash256 valueHash(const Value& value) { return sha3(encode(value)); }

std::vector<Hash256> attachedWorkHashes(const Value& v) {
    if (v.ring_works_dropped) return v.ring_work_hashes;
    std::vector<Hash256> out;
    out.reserve(v.ring.works.size());
    for (const auto& work : v.ring.works) out.push_back(ringWorkHash(work));
    return out;
}

Value withoutWorks(const Value& v) {
    if (v.kind == Value::Kind::Prime && !v.contents.cash_proofs.empty()) {  // cash step 3: the log keeps no proofs
        Value out = v;
        out.contents.cash_proofs.clear();
        return out;
    }
    if (v.kind != Value::Kind::RingBatch || v.ring_works_dropped) return v;
    Value out = v;
    out.ring_work_hashes = attachedWorkHashes(v);
    out.ring_works_dropped = true;
    out.ring.works.clear();
    out.ring.works.shrink_to_fit();
    return out;
}

// D10 domain: tag, network, validator-set digest, (h, k, r), phase, value hash or nil.
Bytes voteSigningPayload(const std::string& network_id, const Hash256& set_digest, const Vote& vote) {
    Writer w;
    w.text("primechain-next/consensus-vote");
    w.text(network_id);
    w.hash(set_digest);
    writeInstance(w, vote.id, vote.round);
    w.u8(static_cast<std::uint8_t>(vote.phase));
    w.u8(vote.value ? 1 : 0);
    if (vote.value) w.hash(*vote.value);
    return w.data();
}

Bytes proposalSigningPayload(const std::string& network_id, const Hash256& set_digest, const Proposal& p) {
    Writer w;
    w.text("primechain-next/consensus-proposal");
    w.text(network_id);
    w.hash(set_digest);
    writeInstance(w, p.id, p.round);
    w.varint(static_cast<std::uint64_t>(p.valid_round + 1));
    w.hash(valueHash(p.value));
    return w.data();
}

bool verifyCertificate(const Certificate& c, const std::vector<Bytes>& keys, const Hash256& set_digest,
                       const std::string& network_id, const Crypto& crypto) {
    const std::size_t n = keys.size();
    if (c.signers.size() != (n + 7) / 8) return false;
    std::size_t next = 0;
    for (std::size_t i = 0; i < c.signers.size() * 8; ++i) {
        if (!(c.signers[i / 8] >> (i % 8) & 1)) continue;
        if (i >= n || next >= c.signatures.size()) return false;
        const Vote v{c.id, c.round, Phase::Precommit, c.value, static_cast<std::uint32_t>(i), {}};
        if (!crypto.verify(keys[i], voteSigningPayload(network_id, set_digest, v), c.signatures[next++]))
            return false;
    }
    return next == c.signatures.size() && next >= quorum(n);
}


// ---------------------------------------------------------------- decoders (A3.2 N1)
// Strict inverses of the encoders above: every byte is accounted for, every count is bounded by
// the bytes that remain, and nothing is verified (signatures are checked later, by the receiver).

bool decode(const Bytes& data, Certificate& out, const Limits& limits, std::string& error) {
    out = {};
    Reader r(data, limits.max_integer_bytes);
    auto fail = [&](const std::string& why) {
        error = r.error().empty() ? why : why + ": " + r.error();
        return false;
    };
    std::string tag;
    std::uint64_t count = 0;
    if (!r.text(tag, 64) || tag != kCertificateTag) return fail("not a consensus certificate");
    if (!r.varint(out.id.h) || !r.varint(out.id.k) || !r.varint(out.round) || !r.hash(out.value))
        return fail("bad certificate header");
    if (!r.bytes(out.signers, data.size())) return fail("bad signer bitmap");
    std::size_t set = 0;
    for (const auto byte : out.signers) set += static_cast<std::size_t>(__builtin_popcount(byte));
    if (!r.varint(count) || count != set) return fail("signature count does not match the signer bitmap");
    for (std::uint64_t i = 0; i < count; ++i) {
        Bytes s;
        if (!r.bytes(s, limits.max_signature_bytes)) return fail("bad certificate signature");
        out.signatures.push_back(std::move(s));
    }
    if (!r.done()) return fail("trailing bytes after certificate");
    return true;
}

bool decode(const Bytes& data, Value& out, const Limits& limits, std::string& error) {
    out = {};
    Reader r(data, limits.max_integer_bytes);
    auto fail = [&](const std::string& why) {
        error = r.error().empty() ? why : why + ": " + r.error();
        return false;
    };
    // Each nested record is decoded by its own canonical decoder; `inner` carries its reason.
    std::string tag, inner;
    std::uint8_t kind = 0, has_previous = 0;
    Bytes raw;
    std::uint64_t count = 0;
    auto list = [&](auto& items, const char* what) {
        // A3.2 N2: a block's lists are bounded by parameter 8 (limits.max_block_items), checked here
        // from the count, before anything is decoded.
        if (!r.varint(count) || count > data.size() || count > limits.max_block_items)
            return fail(std::string("bad ") + what + " count");
        for (std::uint64_t i = 0; i < count; ++i) {
            typename std::decay_t<decltype(items)>::value_type item;
            if (!r.bytes(raw, data.size()) || !primechain::next::decode(raw, item, limits, inner))
                return fail(std::string("bad ") + what + ": " + inner);
            items.push_back(std::move(item));
        }
        return true;
    };
    if (!r.text(tag, 64) || tag != kValueTag) return fail("not a consensus value");
    if (!r.u8(kind)) return fail("bad value kind");
    if (kind == static_cast<std::uint8_t>(Value::Kind::Range)) {
        out.kind = Value::Kind::Range;
        if (!r.bytes(raw, data.size()) || !primechain::next::decode(raw, out.range, limits, inner))
            return fail("bad range: " + inner);
    } else if (kind == static_cast<std::uint8_t>(Value::Kind::RingBatch)) {
        out.kind = Value::Kind::RingBatch;
        if (!r.bytes(raw, data.size()) || !primechain::next::decode(raw, out.ring.batch, limits.max_text, inner))
            return fail("bad ring batch: " + inner);
        if (!r.varint(count) || count > data.size() / 32) return fail("bad work hash count");
        out.ring_works_dropped = true;  // the logged form; the wire codec attaches works it carries
        for (std::uint64_t i = 0; i < count; ++i) {
            Hash256 h{};
            if (!r.hash(h)) return fail("bad work hash");
            out.ring_work_hashes.push_back(h);
        }
    } else if (kind == static_cast<std::uint8_t>(Value::Kind::Prime)) {
        out.kind = Value::Kind::Prime;
        if (!r.bytes(raw, data.size()) || !primechain::next::decode(raw, out.prime, limits, inner))
            return fail("bad prime: " + inner);
        if (!list(out.contents.transfers, "transfer") || !list(out.contents.governance, "governance transaction") ||
            !list(out.contents.ring_commits, "ring commit") || !list(out.contents.ring_payees, "ring payee"))
            return false;
        if (!r.hash(out.contents.header_hash)) return fail("bad header hash");
        if (r.remaining() > 0 && data[data.size() - r.remaining()] == 2) {
            std::uint8_t marker = 0;
            r.u8(marker);
            if (!list(out.contents.notes, "note") || out.contents.notes.empty()) return fail("bad note list");
        }
        if (r.remaining() > 0 && data[data.size() - r.remaining()] == 3) {
            std::uint8_t marker = 0;
            r.u8(marker);
            if (!list(out.contents.banks, "bank transaction") || out.contents.banks.empty()) return fail("bad bank list");
        }
        if (r.remaining() > 0 && data[data.size() - r.remaining()] == 4) {  // positions are checked by the engine
            std::uint8_t marker = 0;
            r.u8(marker);
            if (!r.bytes(raw, data.size()) || !decodeRefusals(raw, out.contents.refused, 4 * limits.max_block_items))
                return fail("bad refusal list");
        }
        if (r.remaining() > 0 && data[data.size() - r.remaining()] == 5) {
            std::uint8_t marker = 0;
            r.u8(marker);
            if (!list(out.contents.puzzles, "puzzle transaction") || out.contents.puzzles.empty()) return fail("bad puzzle list");
        }
        if (r.remaining() > 0 && data[data.size() - r.remaining()] == 6) {
            std::uint8_t marker = 0;
            r.u8(marker);
            if (!list(out.contents.cash, "cash transaction") || out.contents.cash.empty() ||
                out.contents.cash.size() > kMaxCashLeavesPerBlock + kCashSpendsPerBlock)
                return fail("bad cash list");
        }
    } else {
        return fail("unknown value kind");
    }
    if (!r.u8(has_previous) || has_previous > 1) return fail("bad previous-certificate flag");
    if (has_previous) {
        Certificate c;
        if (!r.bytes(raw, data.size()) || !decode(raw, c, limits, inner)) return fail("bad previous certificate: " + inner);
        out.previous = std::move(c);
    }
    if (!r.done()) return fail("trailing bytes after value");
    return true;
}

// ---------------------------------------------------------------- seals (A3.2 N4)

namespace {
constexpr const char* kSealTag = "primechain-next/block-seal";
}

Value sealedValue(const Block& block, const Seal& seal) {
    Value v;
    v.kind = Value::Kind::Prime;
    v.prime = seal.prime;
    v.contents.transfers = block.transfers;
    v.contents.governance = block.governance;
    v.contents.ring_commits = block.ring_commits;
    v.contents.ring_payees = block.ring_payees;
    v.contents.notes = block.notes;
    v.contents.banks = block.banks;
    v.contents.refused = block.refused;
    v.contents.puzzles = block.puzzles;
    v.contents.cash = block.cash;  // without the proofs: the value hash does not cover them
    v.contents.header_hash = blockHash(block.header);
    v.previous = seal.previous;
    return v;
}

bool checkSeal(const Block& block, const Seal& seal, const std::vector<Bytes>& keys, const Hash256& set_digest,
               const std::string& network_id, const Crypto& crypto, std::string& error) {
    const std::string where = " (height " + std::to_string(block.header.height) + ")";
    if (seal.certificate.id.h != block.header.height) { error = "the seal's certificate is for another height" + where; return false; }
    if (!block.prime || seal.prime.network_id != network_id || submissionHash(seal.prime) != block.prime->submission_hash ||
        seal.prime.prime != block.prime->prime) {
        error = "the seal's closing prime is not the block's" + where;
        return false;
    }
    if (block.header.validator_epoch_digest != set_digest) {
        error = "the block names another validator set" + where;
        return false;
    }
    if (valueHash(sealedValue(block, seal)) != seal.certificate.value) {
        error = "the certificate signs another value than this block" + where;
        return false;
    }
    if (!verifyCertificate(seal.certificate, keys, set_digest, network_id, crypto)) {
        error = "the certificate does not verify against the validator set" + where;
        return false;
    }
    return true;
}

Bytes encode(const Seal& s) {
    Writer w;
    w.text(kSealTag);
    w.bytes(encode(s.certificate));
    w.bytes(primechain::next::encode(s.prime));
    w.u8(s.previous ? 1 : 0);
    if (s.previous) w.bytes(encode(*s.previous));
    return w.data();
}

bool decode(const Bytes& data, Seal& out, const Limits& limits, std::string& error) {
    out = {};
    Reader r(data, limits.max_integer_bytes);
    std::string tag, inner;
    Bytes raw;
    std::uint8_t has_previous = 0;
    auto fail = [&](const std::string& why) {
        error = r.error().empty() ? why : why + ": " + r.error();
        return false;
    };
    if (!r.text(tag, 64) || tag != kSealTag) return fail("not a block seal");
    if (!r.bytes(raw, data.size()) || !decode(raw, out.certificate, limits, inner)) return fail("bad seal certificate: " + inner);
    if (!r.bytes(raw, data.size()) || !primechain::next::decode(raw, out.prime, limits, inner)) return fail("bad seal prime: " + inner);
    if (!r.u8(has_previous) || has_previous > 1) return fail("bad seal previous flag");
    if (has_previous) {
        Certificate c;
        if (!r.bytes(raw, data.size()) || !decode(raw, c, limits, inner)) return fail("bad seal previous certificate: " + inner);
        out.previous = std::move(c);
    }
    if (!r.done()) return fail("trailing bytes after seal");
    return true;
}

}  // namespace primechain::next::consensus
