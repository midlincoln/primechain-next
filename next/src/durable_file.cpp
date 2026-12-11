// A3.2 N2: the durable consensus state on disk. See durable_file.hpp.
#include "primechain_next/durable_file.hpp"

#include "primechain_next/merkle.hpp"
#include "primechain_next/wire.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

namespace primechain::next::consensus {
namespace {

namespace fs = std::filesystem;
constexpr char kMagic[8] = {'P', 'C', 'N', 'X', 'C', 'O', 'N', 'S'};
constexpr std::uint8_t kFileVersion = 1;
constexpr std::uint64_t kBodyVersion = 1;
constexpr const char* kStateName = "consensus.dat";
constexpr const char* kCertName = "certs.dat";
constexpr std::size_t kMaxState = std::size_t(1) << 31;  // a sanity bound on the length field
constexpr std::size_t kMaxCertFrame = 1u << 24;

void putU64(Bytes& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
std::uint64_t getU64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

bool readFile(const std::string& path, Bytes& out, std::string& error) {
    out.clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { error = "cannot open " + path + ": " + std::strerror(errno); return false; }
    std::uint8_t buffer[1 << 16];
    for (;;) {
        const ssize_t n = ::read(fd, buffer, sizeof buffer);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "read " + path + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out.insert(out.end(), buffer, buffer + n);
    }
    ::close(fd);
    return true;
}

bool writeAll(int fd, const std::uint8_t* data, std::size_t size, std::string& error) {
    std::size_t done = 0;
    while (done < size) {
        const ssize_t n = ::write(fd, data + done, size - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = std::string("write: ") + std::strerror(errno);
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool syncDirectory(const std::string& dir, std::string& error) {
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0 || ::fsync(fd) != 0) {
        error = "fsync directory " + dir + ": " + std::strerror(errno);
        if (fd >= 0) ::close(fd);
        return false;
    }
    ::close(fd);
    return true;
}

bool replaceFile(const std::string& dir, const std::string& name, const Bytes& data, std::string& error) {
    const std::string tmp = dir + "/" + name + ".tmp", path = dir + "/" + name;
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { error = "create " + tmp + ": " + std::strerror(errno); return false; }
    if (!writeAll(fd, data.data(), data.size(), error) || ::fsync(fd) != 0) {
        if (error.empty()) error = "fsync " + tmp + ": " + std::strerror(errno);
        ::close(fd);
        return false;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) { error = "rename " + tmp + ": " + std::strerror(errno); return false; }
    return syncDirectory(dir, error);
}

Bytes certFrame(const InstanceId& id, const Certificate& c) {
    Writer w;
    w.varint(id.h);
    w.varint(id.k);
    w.bytes(encode(c));
    Bytes frame;
    putU64(frame, w.data().size());
    const Hash256 lh = sha3(frame);  // the length has its own check: a corrupt length is not taken for a short file
    frame.insert(frame.end(), lh.begin(), lh.begin() + 8);
    frame.insert(frame.end(), w.data().begin(), w.data().end());
    const Hash256 h = sha3(w.data());
    frame.insert(frame.end(), h.begin(), h.end());
    return frame;
}

// Decoder limits for stored state: the policy-independent hard bounds (no per-block caps: a stored
// value was valid when it was signed or decided).
Limits storedLimits() { return Limits{}; }

wire::Context storedContext(const std::string& network_id) {
    wire::Context c = wire::makeContext(network_id, wire::kValidatorLink, defaultParameters());
    c.decode_limits = storedLimits();
    return c;
}

template <typename T>
bool decodeMessage(const Bytes& body, wire::Type type, const wire::Context& context, T& out, std::string& error) {
    wire::Header header;
    header.type = static_cast<std::uint8_t>(type);
    header.body_bytes = static_cast<std::uint32_t>(body.size());
    wire::Message m;
    if (body.size() > 0xffffffffu || wire::decodeBody(header, body, context, m, error) != wire::Refusal::None) return false;
    if (!std::holds_alternative<T>(m)) { error = "wrong message kind"; return false; }
    out = std::move(std::get<T>(m));
    return true;
}

void writeOptionalValue(Writer& w, const std::optional<Value>& v) {
    w.u8(v ? 1 : 0);
    if (v) w.bytes(wire::encodeValue(*v));
}

}  // namespace

Bytes encodeDurable(const Durable& d) {
    Writer w;
    w.text("primechain-next/consensus-state");
    w.varint(kBodyVersion);
    w.varint(d.decisions.size());
    for (const auto& [id, decision] : d.decisions) w.bytes(wire::encodeBody(decision));
    w.varint(d.missed.size());
    for (const auto& [key, n] : d.missed) {
        w.hash(key);
        w.varint(n);
    }
    w.u8(d.previous_id ? 1 : 0);
    if (d.previous_id) {
        w.varint(d.previous_id->h);
        w.varint(d.previous_id->k);
    }
    w.hash(d.previous_value);
    w.varint(d.previous_keys.size());
    for (const auto& k : d.previous_keys) w.bytes(k);
    w.hash(d.previous_digest);
    w.varint(d.previous_candidates.size());
    for (const auto c : d.previous_candidates) w.varint(c);
    w.varint(d.set_change_heights.size());
    for (const auto h : d.set_change_heights) w.varint(h);
    w.u8(d.previous_ring_batch ? 1 : 0);
    w.varint(d.id.h);
    w.varint(d.id.k);
    w.varint(d.round);
    writeOptionalValue(w, d.locked);
    w.varint(static_cast<std::uint64_t>(d.locked_round + 1));
    writeOptionalValue(w, d.valid);
    w.varint(static_cast<std::uint64_t>(d.valid_round + 1));
    w.varint(d.sent.size());
    for (const auto& v : d.sent) w.bytes(wire::encodeBody(v));
    w.varint(d.proposed.size());
    for (const auto& p : d.proposed) w.bytes(wire::encodeBody(p));
    w.u8(d.deciding ? 1 : 0);
    if (d.deciding) {
        w.bytes(wire::encodeBody(d.deciding->decision));
        w.varint(d.deciding->keys.size());
        for (const auto& k : d.deciding->keys) w.bytes(k);
        w.hash(d.deciding->set_digest);
        w.varint(d.deciding->candidates.size());
        for (const auto c : d.deciding->candidates) w.varint(c);
    }
    return w.data();
}

bool decodeDurable(const Bytes& data, Durable& out, const std::string& network_id, std::string& error) {
    out = Durable{};
    const Limits limits = storedLimits();
    const wire::Context context = storedContext(network_id);
    Reader r(data, limits.max_integer_bytes);
    auto fail = [&](const std::string& why) {
        error = "consensus state: " + why + (r.error().empty() ? "" : ": " + r.error());
        return false;
    };
    std::string tag, inner;
    std::uint64_t version = 0, n = 0;
    Bytes raw;
    auto count = [&](std::uint64_t& c) { return r.varint(c) && c <= r.remaining(); };
    auto index32 = [&](std::uint32_t& v) {
        std::uint64_t x = 0;
        if (!r.varint(x) || x > UINT32_MAX) return false;
        v = static_cast<std::uint32_t>(x);
        return true;
    };
    auto optionalValue = [&](std::optional<Value>& v) {
        std::uint8_t has = 0;
        if (!r.u8(has) || has > 1) return false;
        if (!has) return true;
        Value value;
        if (!r.bytes(raw, data.size()) || !wire::decodeValue(raw, value, limits, inner)) return false;
        v = std::move(value);
        return true;
    };
    auto signedRound = [&](std::int64_t& v) {
        std::uint64_t x = 0;
        if (!r.varint(x) || x > static_cast<std::uint64_t>(INT64_MAX)) return false;
        v = static_cast<std::int64_t>(x) - 1;
        return true;
    };
    if (!r.text(tag, 64) || tag != "primechain-next/consensus-state" || !r.varint(version) || version != kBodyVersion)
        return fail("not a consensus state, or an unknown version");
    if (!count(n)) return fail("bad decision count");
    for (std::uint64_t i = 0; i < n; ++i) {
        Decision d;
        if (!r.bytes(raw, data.size()) || !decodeMessage(raw, wire::Type::Decision, context, d, inner))
            return fail("bad decision: " + inner);
        const InstanceId id = d.id;
        if (!out.decisions.emplace(id, std::move(d)).second) return fail("decision twice");
    }
    if (!count(n)) return fail("bad missed count");
    for (std::uint64_t i = 0; i < n; ++i) {
        Hash256 key{};
        std::uint64_t missed = 0;
        if (!r.hash(key) || !r.varint(missed) || !out.missed.emplace(key, missed).second) return fail("bad missed entry");
    }
    std::uint8_t flag = 0;
    if (!r.u8(flag) || flag > 1) return fail("bad previous flag");
    if (flag) {
        InstanceId id;
        if (!r.varint(id.h) || !r.varint(id.k)) return fail("bad previous instance");
        out.previous_id = id;
    }
    if (!r.hash(out.previous_value) || !count(n)) return fail("bad previous value");
    for (std::uint64_t i = 0; i < n; ++i) {
        if (!r.bytes(raw, limits.max_key_bytes)) return fail("bad previous key");
        out.previous_keys.push_back(raw);
    }
    if (!r.hash(out.previous_digest) || !count(n)) return fail("bad previous digest");
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint32_t c = 0;
        if (!index32(c)) return fail("bad previous candidate");
        out.previous_candidates.push_back(c);
    }
    if (!count(n)) return fail("bad set-change count");
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint64_t h = 0;
        if (!r.varint(h) || !out.set_change_heights.insert(h).second) return fail("bad set-change height");
    }
    if (!r.u8(flag) || flag > 1) return fail("bad ring-batch flag");
    out.previous_ring_batch = flag == 1;
    if (!r.varint(out.id.h) || !r.varint(out.id.k) || !r.varint(out.round)) return fail("bad instance");
    if (!optionalValue(out.locked) || !signedRound(out.locked_round)) return fail("bad locked value: " + inner);
    if (!optionalValue(out.valid) || !signedRound(out.valid_round)) return fail("bad valid value: " + inner);
    if (!count(n)) return fail("bad vote count");
    for (std::uint64_t i = 0; i < n; ++i) {
        Vote v;
        if (!r.bytes(raw, data.size()) || !decodeMessage(raw, wire::Type::Vote, context, v, inner)) return fail("bad vote: " + inner);
        out.sent.push_back(std::move(v));
    }
    if (!count(n)) return fail("bad proposal count");
    for (std::uint64_t i = 0; i < n; ++i) {
        Proposal p;
        if (!r.bytes(raw, data.size()) || !decodeMessage(raw, wire::Type::Proposal, context, p, inner))
            return fail("bad proposal: " + inner);
        out.proposed.push_back(std::move(p));
    }
    if (!r.u8(flag) || flag > 1) return fail("bad deciding flag");
    if (flag) {
        Deciding x;
        if (!r.bytes(raw, data.size()) || !decodeMessage(raw, wire::Type::Decision, context, x.decision, inner))
            return fail("bad deciding decision: " + inner);
        if (!count(n)) return fail("bad deciding keys");
        for (std::uint64_t i = 0; i < n; ++i) {
            if (!r.bytes(raw, limits.max_key_bytes)) return fail("bad deciding key");
            x.keys.push_back(raw);
        }
        if (!r.hash(x.set_digest) || !count(n)) return fail("bad deciding digest");
        for (std::uint64_t i = 0; i < n; ++i) {
            std::uint32_t c = 0;
            if (!index32(c)) return fail("bad deciding candidate");
            x.candidates.push_back(c);
        }
        out.deciding = std::move(x);
    }
    if (!r.done()) return fail("trailing bytes");
    return true;
}

namespace {
// The certificate log's frames from `pos` (an incomplete final frame stops the scan at its start).
bool parseCertLog(const Bytes& file, const std::string& certs, std::map<InstanceId, Certificate>* out,
                  std::optional<InstanceId>& last, std::uint64_t& frames, std::size_t& pos, std::string& error) {
    while (pos < file.size()) {
        if (file.size() - pos < 16) break;  // an incomplete final frame
        const std::uint64_t n = getU64(file.data() + pos);
        const Hash256 lh = sha3(Bytes(file.begin() + static_cast<std::ptrdiff_t>(pos), file.begin() + static_cast<std::ptrdiff_t>(pos + 8)));
        if (!std::equal(lh.begin(), lh.begin() + 8, file.begin() + static_cast<std::ptrdiff_t>(pos + 8)) || n == 0 || n > kMaxCertFrame) {
            error = "corrupt certificate log " + certs + ": bad frame length at offset " + std::to_string(pos);
            return false;
        }
        if (file.size() - pos - 16 < n + 32) break;  // an incomplete final frame
        const Bytes frame(file.begin() + static_cast<std::ptrdiff_t>(pos + 16),
                          file.begin() + static_cast<std::ptrdiff_t>(pos + 16 + n));
        const Hash256 fh = sha3(frame);
        if (!std::equal(fh.begin(), fh.end(), file.begin() + static_cast<std::ptrdiff_t>(pos + 16 + n))) {
            error = "corrupt certificate log " + certs + ": checksum mismatch at offset " + std::to_string(pos);
            return false;
        }
        Reader r(frame, 64);
        InstanceId id;
        Bytes raw;
        Certificate c;
        std::string inner;
        if (!r.varint(id.h) || !r.varint(id.k) || !r.bytes(raw, frame.size()) || !r.done() ||
            !decode(raw, c, storedLimits(), inner) || c.id != id || (last && !(*last < id))) {
            error = "corrupt certificate log " + certs + ": bad frame at offset " + std::to_string(pos) + " " + inner;
            return false;
        }
        if (out) (*out)[id] = std::move(c);
        last = id;
        ++frames;
        pos += 16 + n + 32;
    }
    return true;
}
}  // namespace

bool DurableFile::open(const std::string& directory, const std::string& network_id, bool& found, std::string& error) {
    dir_ = directory;
    network_ = network_id;
    last_.clear();
    last_cert_.reset();
    cert_frames_ = 0;
    const std::string state = dir_ + "/" + kStateName, certs = dir_ + "/" + kCertName;
    std::error_code ec;
    const bool has_state = fs::exists(state, ec), has_certs = fs::exists(certs, ec);
    // The first save creates an empty certs.dat, then consensus.dat: an empty log alone is a node that
    // stopped before its first state was written.
    const bool empty_log = has_certs && fs::file_size(certs, ec) == 0;
    found = has_state || (has_certs && !empty_log);
    if (!found) return true;
    if (!has_state || !has_certs) {
        error = std::string("consensus state incomplete in ") + dir_ + ": " + (has_state ? kCertName : kStateName) +
                " is missing (refusing to start; it is never recreated silently)";
        return false;
    }
    Bytes file;
    if (!readFile(state, file, error)) return false;
    if (file.size() < 8 + 1 + 8 + 32 || std::memcmp(file.data(), kMagic, 8) != 0 || file[8] != kFileVersion) {
        error = "corrupt consensus state " + state + ": bad header";
        return false;
    }
    const std::uint64_t length = getU64(file.data() + 9);
    if (length > kMaxState || file.size() != 17 + length + 32) {
        error = "corrupt consensus state " + state + ": bad length";
        return false;
    }
    Bytes body(file.begin() + 17, file.begin() + 17 + static_cast<std::ptrdiff_t>(length));
    const Hash256 h = sha3(body);
    if (!std::equal(h.begin(), h.end(), file.begin() + 17 + static_cast<std::ptrdiff_t>(length))) {
        error = "corrupt consensus state " + state + ": checksum mismatch";
        return false;
    }
    last_ = std::move(body);
    // The certificate log: checked here, not kept (load() reads it again; state store stage 6).
    if (!readFile(certs, file, error)) return false;
    std::size_t pos = 0;
    if (!parseCertLog(file, certs, nullptr, last_cert_, cert_frames_, pos, error)) return false;
    if (pos < file.size()) {  // an interrupted append: drop the partial frame (as the block file does)
        if (::truncate(certs.c_str(), static_cast<off_t>(pos)) != 0) {
            error = "truncate " + certs + ": " + std::strerror(errno);
            return false;
        }
    }
    return true;
}

bool DurableFile::load(Durable& out, std::string& error) const {
    if (!decodeDurable(last_, out, network_, error)) {
        error = "corrupt consensus state " + dir_ + "/" + kStateName + ": " + error;
        return false;
    }
    // The certificates as they are on disk now (not kept in memory between loads).
    Bytes file;
    if (!readFile(dir_ + "/" + kCertName, file, error)) return false;
    std::optional<InstanceId> last;
    std::uint64_t frames = 0;
    std::size_t pos = 0;
    out.certificates.clear();
    return parseCertLog(file, dir_ + "/" + kCertName, &out.certificates, last, frames, pos, error);
}

bool DurableFile::appendCertificates(const Durable& d, std::string& error) {
    auto it = last_cert_ ? d.certificates.upper_bound(*last_cert_) : d.certificates.begin();
    if (it == d.certificates.end()) return true;
    Bytes frames;
    std::optional<InstanceId> last = last_cert_;
    std::uint64_t added = 0;
    for (; it != d.certificates.end(); ++it) {
        const Bytes f = certFrame(it->first, it->second);
        frames.insert(frames.end(), f.begin(), f.end());
        last = it->first;
        ++added;
    }
    const std::string path = dir_ + "/" + kCertName;
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) { error = "open " + path + ": " + std::strerror(errno); return false; }
    if (!writeAll(fd, frames.data(), frames.size(), error) || ::fdatasync(fd) != 0) {
        if (error.empty()) error = "fsync " + path + ": " + std::strerror(errno);
        ::close(fd);
        return false;
    }
    ::close(fd);
    last_cert_ = last;
    cert_frames_ += added;
    return true;
}

bool DurableFile::compact(const Durable& d, std::string& error) {
    Bytes all;
    for (const auto& [id, c] : d.certificates) {
        const Bytes f = certFrame(id, c);
        all.insert(all.end(), f.begin(), f.end());
    }
    if (!replaceFile(dir_, kCertName, all, error)) return false;
    cert_frames_ = d.certificates.size();
    last_cert_ = d.certificates.empty() ? std::nullopt : std::optional<InstanceId>(d.certificates.rbegin()->first);
    return true;
}

bool DurableFile::save(const Durable& d, std::string& error) {
    const std::string certs = dir_ + "/" + kCertName;
    std::error_code ec;
    if (!fs::exists(certs, ec)) {  // the first save of a new node creates both files
        if (!replaceFile(dir_, kCertName, {}, error)) return false;
    }
    // Certificates first: the state file never names a previous instance whose certificate is not on disk.
    if (cert_frames_ > 2 * d.certificates.size() + 1000) {
        if (!compact(d, error)) return false;
    } else if (!appendCertificates(d, error)) {
        return false;
    }
    Bytes body = encodeDurable(d);
    if (body == last_ && fs::exists(dir_ + "/" + kStateName, ec)) return true;
    Bytes file(kMagic, kMagic + 8);
    file.push_back(kFileVersion);
    putU64(file, body.size());
    file.insert(file.end(), body.begin(), body.end());
    const Hash256 h = sha3(body);
    file.insert(file.end(), h.begin(), h.end());
    if (!replaceFile(dir_, kStateName, file, error)) return false;
    last_ = std::move(body);
    ++writes_;
    return true;
}

}  // namespace primechain::next::consensus

// ---------------------------------------------------------------- A3.2 N4: seals and the catch-up marker

namespace primechain::next::consensus {
namespace {

constexpr const char* kSealName = "seals.dat";
constexpr const char* kMarkerName = "catchup.dat";
constexpr char kMarkerMagic[8] = {'P', 'C', 'N', 'X', 'C', 'A', 'T', 'C'};
constexpr std::size_t kMaxSealFrame = 1u << 26;

Bytes sealFrame(std::uint64_t height, const Bytes& seal) {
    Writer w;
    w.varint(height);
    w.bytes(seal);
    Bytes frame;
    putU64(frame, w.data().size());
    const Hash256 lh = sha3(frame);
    frame.insert(frame.end(), lh.begin(), lh.begin() + 8);
    frame.insert(frame.end(), w.data().begin(), w.data().end());
    const Hash256 h = sha3(w.data());
    frame.insert(frame.end(), h.begin(), h.end());
    return frame;
}

bool preadAll(int fd, std::uint8_t* data, std::size_t size, std::uint64_t at) {
    std::size_t done = 0;
    while (done < size) {
        const ssize_t n = ::pread(fd, data + done, size - done, static_cast<off_t>(at + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}

}  // namespace

bool SealFile::open(const std::string& directory, std::string& error) {
    dir_ = directory;
    index_.clear();
    end_ = 0;
    const std::string path = dir_ + "/" + kSealName;
    std::error_code ec;
    if (!fs::exists(path, ec)) return true;  // created by the first append
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { error = "cannot open " + path + ": " + std::strerror(errno); return false; }
    struct stat st{};
    ::fstat(fd, &st);
    const std::uint64_t size = static_cast<std::uint64_t>(st.st_size);
    std::uint64_t pos = 0;
    std::optional<std::uint64_t> last;
    while (pos < size) {
        if (size - pos < 16) break;  // an incomplete final frame
        std::uint8_t head[16];
        if (!preadAll(fd, head, 16, pos)) { error = "read " + path; ::close(fd); return false; }
        const std::uint64_t n = getU64(head);
        const Hash256 lh = sha3(Bytes(head, head + 8));
        if (!std::equal(lh.begin(), lh.begin() + 8, head + 8) || n == 0 || n > kMaxSealFrame) {
            error = "corrupt seal file " + path + ": bad frame length at offset " + std::to_string(pos);
            ::close(fd);
            return false;
        }
        if (size - pos - 16 < n + 32) break;  // an incomplete final frame
        Bytes body(n + 32);
        if (!preadAll(fd, body.data(), body.size(), pos + 16)) { error = "read " + path; ::close(fd); return false; }
        const Bytes payload(body.begin(), body.begin() + static_cast<std::ptrdiff_t>(n));
        const Hash256 h = sha3(payload);
        Reader r(payload, 64);
        std::uint64_t height = 0;
        Bytes raw;
        if (!std::equal(h.begin(), h.end(), body.begin() + static_cast<std::ptrdiff_t>(n)) || !r.varint(height) ||
            !r.bytes(raw, n) || !r.done() || (last && height <= *last)) {
            error = "corrupt seal file " + path + ": bad frame at offset " + std::to_string(pos);
            ::close(fd);
            return false;
        }
        index_[height] = {pos, 16 + n + 32};
        last = height;
        pos += 16 + n + 32;
    }
    ::close(fd);
    if (pos < size && ::truncate(path.c_str(), static_cast<off_t>(pos)) != 0) {  // an interrupted append
        error = "truncate " + path + ": " + std::strerror(errno);
        return false;
    }
    end_ = pos;
    return true;
}

bool SealFile::readRaw(std::uint64_t height, Bytes& seal, std::string& error) const {
    const auto it = index_.find(height);
    if (it == index_.end()) { error = "no seal for height " + std::to_string(height); return false; }
    const std::string path = dir_ + "/" + kSealName;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { error = "cannot open " + path + ": " + std::strerror(errno); return false; }
    Bytes frame(it->second.second);
    const bool ok = preadAll(fd, frame.data(), frame.size(), it->second.first);
    ::close(fd);
    if (!ok || frame.size() < 16 + 32) { error = "read " + path; return false; }
    const std::uint64_t n = getU64(frame.data());
    if (n + 48 != frame.size()) { error = "corrupt seal file " + path + " at height " + std::to_string(height); return false; }
    const Bytes body(frame.begin() + 16, frame.begin() + 16 + static_cast<std::ptrdiff_t>(n));
    const Hash256 h = sha3(body);
    Reader r(body, 64);
    std::uint64_t got = 0;
    if (!std::equal(h.begin(), h.end(), frame.begin() + 16 + static_cast<std::ptrdiff_t>(n)) || !r.varint(got) ||
        got != height || !r.bytes(seal, n) || !r.done()) {
        error = "corrupt seal file " + path + " at height " + std::to_string(height);
        return false;
    }
    return true;
}

bool SealFile::read(std::uint64_t height, Seal& out, std::string& error) const {
    Bytes raw;
    std::string inner;
    if (!readRaw(height, raw, error)) return false;
    if (!decode(raw, out, storedLimits(), inner)) {
        error = "corrupt seal at height " + std::to_string(height) + ": " + inner;
        return false;
    }
    return true;
}

bool SealFile::append(std::uint64_t height, const Seal& seal, std::string& error) {
    if (const auto l = last(); l && height <= *l) { error = "seal heights must increase"; return false; }
    const Bytes frame = sealFrame(height, encode(seal));
    const std::string path = dir_ + "/" + kSealName;
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) { error = "open " + path + ": " + std::strerror(errno); return false; }
    if (!writeAll(fd, frame.data(), frame.size(), error) || ::fdatasync(fd) != 0) {
        if (error.empty()) error = "fsync " + path + ": " + std::strerror(errno);
        ::close(fd);
        return false;
    }
    ::close(fd);
    index_[height] = {end_, frame.size()};
    end_ += frame.size();
    return true;
}

bool SealFile::compact(const std::function<bool(std::uint64_t)>& keep, std::string& error, bool force) {
    std::size_t kept = 0;
    for (const auto& [h, at] : index_) kept += keep(h) ? 1 : 0;
    if (!force && index_.size() <= 2 * kept + 1000) return true;
    Bytes all;
    std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> index;
    for (const auto& [h, at] : index_) {
        if (!keep(h)) continue;
        Bytes raw;
        if (!readRaw(h, raw, error)) return false;
        const Bytes f = sealFrame(h, raw);
        index[h] = {all.size(), f.size()};
        all.insert(all.end(), f.begin(), f.end());
    }
    if (!replaceFile(dir_, kSealName, all, error)) return false;
    index_ = std::move(index);
    end_ = all.size();
    return true;
}

bool writeCatchupMarker(const std::string& directory, const CatchupMarker& m, std::string& error) {
    Writer w;
    w.varint(1);
    w.varint(m.fork);
    w.varint(m.tip);
    w.varint(m.keys.size());
    for (const auto& k : m.keys) w.bytes(k);
    w.hash(m.digest);
    w.varint(m.set_change_heights.size());
    for (const auto h : m.set_change_heights) w.varint(h);
    Bytes file(kMarkerMagic, kMarkerMagic + 8);
    putU64(file, w.data().size());
    file.insert(file.end(), w.data().begin(), w.data().end());
    const Hash256 h = sha3(w.data());
    file.insert(file.end(), h.begin(), h.end());
    return replaceFile(directory, kMarkerName, file, error);
}

bool readCatchupMarker(const std::string& directory, CatchupMarker& out, bool& found, std::string& error) {
    out = {};
    const std::string path = directory + "/" + kMarkerName;
    std::error_code ec;
    found = fs::exists(path, ec);
    if (!found) return true;
    Bytes file;
    if (!readFile(path, file, error)) return false;
    auto bad = [&](const std::string& why) {
        error = "corrupt catch-up marker " + path + ": " + why + " (refusing to start)";
        return false;
    };
    if (file.size() < 8 + 8 + 32 || std::memcmp(file.data(), kMarkerMagic, 8) != 0) return bad("bad header");
    const std::uint64_t n = getU64(file.data() + 8);
    if (n > (1u << 24) || file.size() != 16 + n + 32) return bad("bad length");
    const Bytes body(file.begin() + 16, file.begin() + 16 + static_cast<std::ptrdiff_t>(n));
    const Hash256 h = sha3(body);
    if (!std::equal(h.begin(), h.end(), file.begin() + 16 + static_cast<std::ptrdiff_t>(n))) return bad("checksum mismatch");
    Reader r(body, 64);
    std::uint64_t version = 0, count = 0;
    if (!r.varint(version) || version != 1 || !r.varint(out.fork) || !r.varint(out.tip) || !r.varint(count) || count > n)
        return bad("bad fields");
    for (std::uint64_t i = 0; i < count; ++i) {
        Bytes k;
        if (!r.bytes(k, 4096)) return bad("bad key");
        out.keys.push_back(std::move(k));
    }
    if (!r.hash(out.digest) || !r.varint(count) || count > n) return bad("bad digest");
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t x = 0;
        if (!r.varint(x)) return bad("bad set change height");
        out.set_change_heights.insert(x);
    }
    if (!r.done()) return bad("trailing bytes");
    return true;
}

bool removeCatchupMarker(const std::string& directory, std::string& error) {
    const std::string path = directory + "/" + kMarkerName;
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
        error = "remove " + path + ": " + std::strerror(errno);
        return false;
    }
    return syncDirectory(directory, error);
}

bool DurableFile::reset(const Durable& d, std::string& error) {
    if (!compact(d, error)) return false;
    Bytes body = encodeDurable(d);
    Bytes file(kMagic, kMagic + 8);
    file.push_back(kFileVersion);
    putU64(file, body.size());
    file.insert(file.end(), body.begin(), body.end());
    const Hash256 h = sha3(body);
    file.insert(file.end(), h.begin(), h.end());
    if (!replaceFile(dir_, kStateName, file, error)) return false;
    last_ = std::move(body);
    ++writes_;
    return true;
}

}  // namespace primechain::next::consensus
