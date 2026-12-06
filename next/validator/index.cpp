// T1a: a follower's index. See index.hpp, docs/t1-plan.md and docs/validator-program.md.
#include "index.hpp"

#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <map>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace primechain::next::validator {

namespace {

namespace fs = std::filesystem;

constexpr std::uint64_t kFileHeader = 16;      // magic (8) and version (8)
constexpr std::uint64_t kFileVersion = 1;
constexpr std::uint32_t kMaxFrame = 16u << 20;  // a frame's payload, at most (damage above it)
constexpr std::size_t kCheckBytes = 8;
constexpr std::uint64_t kFrameOverhead = 4 + kCheckBytes;
constexpr std::uint64_t kTimeRecord = 16;
constexpr std::uint64_t kScanChunk = 1u << 20;
constexpr char kTimesMagic[9] = "PCNXIXTM";

void putLe(std::uint8_t* p, std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}

std::uint64_t getLe(const std::uint8_t* p, int n) {
    std::uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

bool preadAll(int fd, std::uint8_t* out, std::size_t n, std::uint64_t offset) {
    std::size_t done = 0;
    while (done < n) {
        const ssize_t got = ::pread(fd, out + done, n - done, static_cast<off_t>(offset + done));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        done += static_cast<std::size_t>(got);
    }
    return true;
}

bool pwriteAll(int fd, const std::uint8_t* data, std::size_t n, std::uint64_t offset, std::string& error) {
    std::size_t done = 0;
    while (done < n) {
        const ssize_t put = ::pwrite(fd, data + done, n - done, static_cast<off_t>(offset + done));
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) {
            error = std::string("write: ") + std::strerror(errno);
            return false;
        }
        done += static_cast<std::size_t>(put);
    }
    return true;
}

std::uint64_t prefix64(const Hash256& h) { return getLe(h.data(), 8); }

std::string signedText(i128 v) {
    const u128 magnitude = v < 0 ? static_cast<u128>(-v) : static_cast<u128>(v);
    return (v < 0 ? "-" : "") + Amount::fromRaw(magnitude).str();
}

std::uint64_t timeCheck(std::uint64_t height, std::uint64_t time) {
    Bytes b(kTimesMagic, kTimesMagic + 8);
    b.resize(24);
    putLe(b.data() + 8, height, 8);
    putLe(b.data() + 16, time, 8);
    return prefix64(sha3(b));
}

Bytes encodeEntry(const Index::BlockEntry& e) {
    Writer w;
    query::encode(w, e.summary);
    for (std::uint64_t v : {e.txs_start, e.txs_end, e.events_start, e.events_end, e.ranges_start, e.ranges_end}) w.varint(v);
    return w.data();
}

bool decodeEntry(const Bytes& payload, Index::BlockEntry& e) {
    Reader r(payload, Limits{}.max_integer_bytes);
    return query::decode(r, e.summary) && r.varint(e.txs_start) && r.varint(e.txs_end) && r.varint(e.events_start) &&
           r.varint(e.events_end) && r.varint(e.ranges_start) && r.varint(e.ranges_end) && r.done();
}

Bytes encodeTx(const Index::TxEntry& t) {
    Writer w;
    w.hash(t.hash);
    w.varint(t.height);
    w.u8(static_cast<std::uint8_t>(t.kind));
    w.varint(t.position);
    return w.data();
}

bool decodeTx(const Bytes& payload, Index::TxEntry& t) {
    Reader r(payload, Limits{}.max_integer_bytes);
    std::uint8_t kind = 0;
    if (!r.hash(t.hash) || !r.varint(t.height) || !r.u8(kind) || kind < 1 || kind > 7 || !r.varint(t.position) || !r.done())
        return false;
    t.kind = static_cast<query::ItemKind>(kind);
    return true;
}

Bytes encodeRange(const Index::RangeEntry& e) {
    Writer w;
    w.integer(e.start);
    w.integer(e.end);
    w.varint(e.height);
    w.text(e.provider);
    return w.data();
}

bool decodeRange(const Bytes& payload, Index::RangeEntry& e) {
    Reader r(payload, Limits{}.max_integer_bytes);
    return r.integer(e.start) && r.integer(e.end) && r.varint(e.height) && r.text(e.provider, Limits{}.max_text) && r.done();
}

bool decodeEvent(const Bytes& payload, query::Event& e) {
    Reader r(payload, Limits{}.max_integer_bytes);
    return query::decode(r, e) && r.done();
}

Bytes encodeEvent(const query::Event& e) {
    Writer w;
    query::encode(w, e);
    return w.data();
}

}  // namespace

// ---------------------------------------------------------------- a framed, append-only file

class IndexFile {
public:
    using Visit = std::function<bool(std::uint64_t offset, const Bytes& payload, std::string& error)>;

    ~IndexFile() {
        if (fd_ >= 0) ::close(fd_);
    }

    bool open(const std::string& path, const char* magic, std::string& error) {
        path_ = path;
        std::memcpy(magic_.data(), magic, 8);
        fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        if (fd_ < 0) {
            error = "open " + path + ": " + std::strerror(errno);
            return false;
        }
        struct stat st {};
        if (::fstat(fd_, &st) != 0) {
            error = "stat " + path + ": " + std::strerror(errno);
            return false;
        }
        size_ = static_cast<std::uint64_t>(st.st_size);
        std::uint8_t head[kFileHeader];
        if (size_ < kFileHeader) {  // new, or its creation was interrupted
            std::memcpy(head, magic_.data(), 8);
            putLe(head + 8, kFileVersion, 8);
            if (::ftruncate(fd_, 0) != 0 || !pwriteAll(fd_, head, kFileHeader, 0, error)) {
                if (error.empty()) error = std::strerror(errno);
                error = path + ": " + error;
                return false;
            }
            size_ = kFileHeader;
            return true;
        }
        if (!preadAll(fd_, head, kFileHeader, 0) || std::memcmp(head, magic_.data(), 8) != 0 || getLe(head + 8, 8) != kFileVersion) {
            error = path + ": not an index file of version " + std::to_string(kFileVersion);
            return false;
        }
        return true;
    }

    // Visits every complete frame from the header up to `limit` (or the end of the file); `end` is where
    // the scan stopped (an incomplete frame stops it there). A bad checksum or an oversized frame: false.
    bool scan(std::uint64_t limit, const Visit& visit, std::uint64_t& end, std::string& error) const {
        const std::uint64_t stop = std::min(limit, size_);
        Bytes buffer;
        std::uint64_t buffer_at = 0;
        auto have = [&](std::uint64_t at, std::uint64_t n) -> const std::uint8_t* {
            if (at + n > stop) return nullptr;
            if (at < buffer_at || at + n > buffer_at + buffer.size()) {
                const std::uint64_t want = std::min<std::uint64_t>(std::max<std::uint64_t>(n, kScanChunk), stop - at);
                buffer.resize(static_cast<std::size_t>(want));
                buffer_at = at;
                if (!preadAll(fd_, buffer.data(), buffer.size(), at)) {
                    buffer.clear();
                    return nullptr;
                }
            }
            return buffer.data() + (at - buffer_at);
        };
        std::uint64_t pos = kFileHeader;
        while (pos < stop) {
            const std::uint8_t* p = have(pos, 4);
            if (!p) break;
            const std::uint64_t n = getLe(p, 4);
            if (n > kMaxFrame) {
                error = path_ + ": a frame of " + std::to_string(n) + " bytes at offset " + std::to_string(pos);
                return false;
            }
            p = have(pos, kFrameOverhead + n);
            if (!p) break;  // incomplete: an interrupted append
            const Bytes payload(p + 4, p + 4 + n);
            const Hash256 c = check(payload);
            if (std::memcmp(c.data(), p + 4 + n, kCheckBytes) != 0) {
                error = path_ + ": checksum mismatch at offset " + std::to_string(pos);
                return false;
            }
            if (!visit(pos, payload, error)) return false;
            pos += kFrameOverhead + n;
        }
        end = pos;
        return true;
    }

    // T1a repair: the end of the leading frames that are complete, check and pass `valid` (the first
    // incomplete, damaged or invalid frame stops it). Never fails: kFileHeader at worst.
    std::uint64_t goodPrefix(const std::function<bool(const Bytes&)>& valid) const {
        std::uint64_t good = kFileHeader, end = 0;
        std::string ignored;
        scan(
            UINT64_MAX,
            [&](std::uint64_t offset, const Bytes& payload, std::string&) {
                if (!valid(payload)) return false;
                good = offset + kFrameOverhead + payload.size();
                return true;
            },
            end, ignored);
        return good;
    }

    // Appends frames with one write (a height's entries of one file: one syscall per file and height, not one
    // per event, which a bulk send of 1,000 outputs would make 2,001). `offsets`: where each frame starts.
    bool appendAll(const std::vector<Bytes>& payloads, std::vector<std::uint64_t>& offsets, std::string& error) {
        offsets.clear();
        if (payloads.empty()) return true;
        Bytes out;
        std::uint64_t at = size_;
        for (const auto& payload : payloads) {
            offsets.push_back(at);
            const std::size_t base = out.size();
            out.resize(base + static_cast<std::size_t>(kFrameOverhead) + payload.size());
            putLe(out.data() + base, payload.size(), 4);
            std::copy(payload.begin(), payload.end(), out.begin() + static_cast<std::ptrdiff_t>(base + 4));
            const Hash256 c = check(payload);
            std::copy(c.begin(), c.begin() + kCheckBytes, out.begin() + static_cast<std::ptrdiff_t>(base + 4 + payload.size()));
            at += kFrameOverhead + payload.size();
        }
        if (!pwriteAll(fd_, out.data(), out.size(), size_, error)) {
            error = path_ + ": " + error;
            return false;
        }
        size_ = at;
        return true;
    }

    bool append(const Bytes& payload, std::uint64_t& offset, std::string& error) {
        Bytes frame(kFrameOverhead + payload.size());
        putLe(frame.data(), payload.size(), 4);
        std::copy(payload.begin(), payload.end(), frame.begin() + 4);
        const Hash256 c = check(payload);
        std::copy(c.begin(), c.begin() + kCheckBytes, frame.begin() + 4 + static_cast<std::ptrdiff_t>(payload.size()));
        if (!pwriteAll(fd_, frame.data(), frame.size(), size_, error)) {
            error = path_ + ": " + error;
            return false;
        }
        offset = size_;
        size_ += frame.size();
        return true;
    }

    bool read(std::uint64_t offset, Bytes& payload, std::uint64_t& next, std::string& error) const {
        std::uint8_t head[4];
        if (offset < kFileHeader || offset + 4 > size_ || !preadAll(fd_, head, 4, offset)) {
            error = path_ + ": no frame at offset " + std::to_string(offset);
            return false;
        }
        const std::uint64_t n = getLe(head, 4);
        if (n > kMaxFrame || offset + kFrameOverhead + n > size_) {
            error = path_ + ": bad frame at offset " + std::to_string(offset);
            return false;
        }
        Bytes data(static_cast<std::size_t>(n + kCheckBytes));
        if (!preadAll(fd_, data.data(), data.size(), offset + 4)) {
            error = path_ + ": cannot read offset " + std::to_string(offset);
            return false;
        }
        payload.assign(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(n));
        const Hash256 c = check(payload);
        if (std::memcmp(c.data(), data.data() + n, kCheckBytes) != 0) {
            error = path_ + ": checksum mismatch at offset " + std::to_string(offset);
            return false;
        }
        next = offset + kFrameOverhead + n;
        return true;
    }

    bool truncate(std::uint64_t size, std::string& error) {
        if (::ftruncate(fd_, static_cast<off_t>(size)) != 0) {
            error = "truncate " + path_ + ": " + std::strerror(errno);
            return false;
        }
        size_ = size;
        return true;
    }

    bool sync(std::string& error) {
        if (::fsync(fd_) != 0) {
            error = "fsync " + path_ + ": " + std::strerror(errno);
            return false;
        }
        return true;
    }

    std::uint64_t size() const { return size_; }

private:
    Hash256 check(const Bytes& payload) const {
        Bytes b(magic_.begin(), magic_.end());
        b.insert(b.end(), payload.begin(), payload.end());
        return sha3(b);
    }

    std::string path_;
    std::array<std::uint8_t, 8> magic_{};
    int fd_{-1};
    std::uint64_t size_{0};
};

// ---------------------------------------------------------------- Index

Index::Index() = default;

Index::~Index() { close(); }

void Index::close() {
    blocks_.reset();
    txs_.reset();
    events_.reset();
    ranges_.reset();
    if (times_fd_ >= 0) ::close(times_fd_);
    times_fd_ = -1;
    height_ = 0;
    block_marks_.clear();
    txs_end_ = events_end_ = ranges_end_ = 0;
    items_.clear();
    by_address_.clear();
    range_offsets_.clear();
    event_count_ = 0;
}

bool Index::open(const std::string& dir, std::string& error, bool repair) {
    close();
    repaired_.clear();
    dir_ = dir;
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        error = "create " + dir + ": " + ec.message();
        return false;
    }
    blocks_ = std::make_unique<IndexFile>();
    txs_ = std::make_unique<IndexFile>();
    events_ = std::make_unique<IndexFile>();
    ranges_ = std::make_unique<IndexFile>();
    if (!blocks_->open(dir + "/blocks.ix", "PCNXIXBL", error) || !txs_->open(dir + "/txs.ix", "PCNXIXTX", error) ||
        !events_->open(dir + "/events.ix", "PCNXIXEV", error) || !ranges_->open(dir + "/ranges.ix", "PCNXIXRG", error))
        return false;
    // times.ix: fixed records after the header (not derived; never a reason to rebuild).
    const std::string times = dir + "/times.ix";
    times_fd_ = ::open(times.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (times_fd_ < 0) {
        error = "open " + times + ": " + std::strerror(errno);
        return false;
    }
    {
        struct stat st {};
        std::uint8_t head[kFileHeader];
        bool fresh = ::fstat(times_fd_, &st) != 0 || static_cast<std::uint64_t>(st.st_size) < kFileHeader;
        if (!fresh && (!preadAll(times_fd_, head, kFileHeader, 0) || std::memcmp(head, kTimesMagic, 8) != 0)) fresh = true;
        if (fresh) {
            std::memcpy(head, kTimesMagic, 8);
            putLe(head + 8, kFileVersion, 8);
            if (::ftruncate(times_fd_, 0) != 0 || !pwriteAll(times_fd_, head, kFileHeader, 0, error)) {
                error = times + ": " + (error.empty() ? std::string(std::strerror(errno)) : error);
                return false;
            }
        }
    }
    // Repair: how far each of the other files holds frames that are complete, check and decode. A height
    // counts only if its entries lie inside these prefixes (a plain open needs no such pass: any damage
    // fails it below).
    std::uint64_t txs_good = UINT64_MAX, events_good = UINT64_MAX, ranges_good = UINT64_MAX;
    if (repair) {
        txs_good = txs_->goodPrefix([](const Bytes& p) { TxEntry t; return decodeTx(p, t); });
        events_good = events_->goodPrefix([](const Bytes& p) { query::Event e; return decodeEvent(p, e); });
        ranges_good = ranges_->goodPrefix([](const Bytes& p) { RangeEntry r; return decodeRange(p, r); });
    }
    // blocks.ix: consecutive heights from 1, each starting where the previous one ended in the other files.
    std::uint64_t txs = kFileHeader, events = kFileHeader, ranges = kFileHeader, end = 0, blocks_good = kFileHeader;
    std::string damage;
    const bool ok = blocks_->scan(
        UINT64_MAX,
        [&](std::uint64_t offset, const Bytes& payload, std::string& why) {
            BlockEntry e;
            if (!decodeEntry(payload, e)) {
                why = "blocks.ix: bad entry at offset " + std::to_string(offset);
                return false;
            }
            if (e.summary.height != height_ + 1 || e.summary.local_time != 0) {
                why = "blocks.ix: height " + std::to_string(e.summary.height) + " after " + std::to_string(height_);
                return false;
            }
            if (e.txs_start != txs || e.events_start != events || e.ranges_start != ranges || e.txs_end < e.txs_start ||
                e.events_end < e.events_start || e.ranges_end < e.ranges_start) {
                why = "blocks.ix: the offsets of height " + std::to_string(e.summary.height) + " do not follow";
                return false;
            }
            if (e.txs_end > txs_good || e.events_end > events_good || e.ranges_end > ranges_good) {  // repair only
                why = "the entries of height " + std::to_string(e.summary.height) + " are damaged or missing";
                return false;
            }
            if ((e.summary.height - 1) % kBlockStride == 0) block_marks_.push_back(offset);
            height_ = e.summary.height;
            txs = e.txs_end;
            events = e.events_end;
            ranges = e.ranges_end;
            blocks_good = offset + kFrameOverhead + payload.size();
            return true;
        },
        end, damage);
    if (!ok) {
        if (!repair) {
            error = damage;
            return false;
        }
        end = blocks_good;  // the last height that is complete and checks everywhere
        repaired_ = damage + "; cut back to height " + std::to_string(height_);
    }
    if (end < blocks_->size() && !blocks_->truncate(end, error)) return false;  // an incomplete last frame (or damage)
    // The other files hold exactly the entries of the complete heights; what follows is an interrupted height.
    auto load = [&](IndexFile& file, std::uint64_t until, const std::string& name, const IndexFile::Visit& visit) {
        if (file.size() < until) {
            error = name + " is shorter than blocks.ix says";
            return false;
        }
        std::uint64_t stop = 0;
        if (!file.scan(until, visit, stop, error)) return false;
        if (stop != until) {
            error = name + ": the frames do not end where blocks.ix says";
            return false;
        }
        return file.size() == until || file.truncate(until, error);
    };
    if (!load(*txs_, txs, "txs.ix", [&](std::uint64_t offset, const Bytes& payload, std::string& why) {
            TxEntry t;
            if (!decodeTx(payload, t) || t.height < 1 || t.height > height_) {
                why = "txs.ix: bad entry at offset " + std::to_string(offset);
                return false;
            }
            items_.emplace(prefix64(t.hash), offset);
            return true;
        }))
        return false;
    if (!load(*events_, events, "events.ix", [&](std::uint64_t offset, const Bytes& payload, std::string& why) {
            query::Event e;
            if (!decodeEvent(payload, e) || e.height < 1 || e.height > height_) {
                why = "events.ix: bad entry at offset " + std::to_string(offset);
                return false;
            }
            by_address_[e.address].push_back(offset);
            ++event_count_;
            return true;
        }))
        return false;
    if (!load(*ranges_, ranges, "ranges.ix", [&](std::uint64_t offset, const Bytes& payload, std::string& why) {
            RangeEntry r;
            if (!decodeRange(payload, r) || r.height < 1 || r.height > height_) {
                why = "ranges.ix: bad entry at offset " + std::to_string(offset);
                return false;
            }
            range_offsets_.push_back(offset);
            return true;
        }))
        return false;
    txs_end_ = txs;
    events_end_ = events;
    ranges_end_ = ranges;
    // times.ix: records past the index height are kept. They are of heights this follower applied (the same
    // chain: a rollback cuts them with truncate()), so a height indexed again after an interrupted append or
    // a repair keeps its local time; they are read only for indexed heights.
    return true;
}

bool Index::add(const Engine& engine, const Block& block, const std::optional<RingBatch>& batch, std::uint64_t time,
                std::string& error) {
    const std::uint64_t h = block.header.height;
    if (!blocks_) {
        error = "index: not open";
        return false;
    }
    if (h != height_ + 1) {
        error = "index: height " + std::to_string(h) + " is not the next height " + std::to_string(height_ + 1);
        return false;
    }
    if (h > 2 && engine.height() != h) {  // the genesis seeds are indexed from an engine already past them
        error = "index: the engine is at height " + std::to_string(engine.height()) + ", not at " + std::to_string(h);
        return false;
    }
    if (txs_->size() != txs_end_ || events_->size() != events_end_ || ranges_->size() != ranges_end_) {
        error = "index: the files do not end where the last height did (an earlier write failed)";
        return false;
    }
    // Items, in a fixed order: transfers, governance, ring commits, ring payees, then the ring batch's reveals.
    std::vector<TxEntry> tx_entries;
    auto item = [&](const Bytes& encoded, query::ItemKind kind, std::size_t position) {
        tx_entries.push_back(TxEntry{sha3(encoded), h, kind, static_cast<std::uint64_t>(position)});
    };
    for (std::size_t i = 0; i < block.transfers.size(); ++i) item(encode(block.transfers[i]), query::ItemKind::Transfer, i);
    for (std::size_t i = 0; i < block.governance.size(); ++i) item(encode(block.governance[i]), query::ItemKind::Governance, i);
    for (std::size_t i = 0; i < block.ring_commits.size(); ++i) item(encode(block.ring_commits[i]), query::ItemKind::RingCommit, i);
    for (std::size_t i = 0; i < block.ring_payees.size(); ++i) item(encode(block.ring_payees[i]), query::ItemKind::RingPayee, i);
    for (std::size_t i = 0; i < block.notes.size(); ++i) item(encode(block.notes[i]), query::ItemKind::Note, i);  // M2
    for (std::size_t i = 0; i < block.banks.size(); ++i) item(encode(block.banks[i]), query::ItemKind::Bank, i);  // M3
    if (batch)
        for (std::size_t i = 0; i < batch->reveals.size(); ++i) item(encode(batch->reveals[i]), query::ItemKind::RingReveal, i);
    // Events: the engine's report for this height, checked against the ledger before anything is written.
    std::vector<query::Event> events;
    if (h > 2 && engine.lastChangesHeight() == h) {
        std::map<std::pair<AssetId, Address>, i128> sums;
        for (const auto& c : engine.lastChanges()) {
            query::Event e;
            e.height = h;
            e.address = c.address;
            e.asset = query::Asset{c.asset.ring, c.asset.q, c.asset.i};
            e.negative = c.negative;
            e.amount = c.amount;
            e.kind = static_cast<query::EventKind>(c.kind);
            if (c.kind == BalanceChange::Kind::RangeReward) {
                e.ref = query::RefKind::Range;
                e.start = c.start;
                e.end = c.end;
            } else if (c.kind == BalanceChange::Kind::PrimeReward) {
                e.ref = query::RefKind::Prime;
                e.end = c.end;
            } else if (c.item != Hash256{}) {
                e.ref = query::RefKind::Item;
                e.item = c.item;
            }
            const i128 v = static_cast<i128>(c.amount.raw());
            sums[std::make_pair(c.asset, c.address)] += c.negative ? -v : v;
            events.push_back(std::move(e));
        }
        const auto& before = engine.lastBalancesBefore();
        if (before.size() != sums.size()) {
            error = "index: height " + std::to_string(h) + ": the engine reports " + std::to_string(before.size()) +
                    " balances before and " + std::to_string(sums.size()) + " touched";
            return false;
        }
        for (const auto& [key, sum] : sums) {
            const auto it = before.find(key);
            const i128 now = static_cast<i128>(engine.assets().owned(key.first, key.second).raw());
            if (it == before.end() || static_cast<i128>(it->second.raw()) + sum != now) {
                error = "index: height " + std::to_string(h) + ": the events of " + key.second + " in asset " + key.first.str() +
                        " sum to " + signedText(sum) + ", the ledger moved it from " +
                        (it == before.end() ? std::string("?") : it->second.str()) + " to " + signedText(now);
                return false;
            }
        }
    }
    std::vector<RangeEntry> ranges;
    for (const auto& r : block.ranges) ranges.push_back(RangeEntry{r.accepted_start, r.end, h, r.provider});
    BlockEntry entry;
    query::BlockSummary& s = entry.summary;
    s.height = h;
    s.hash = blockHash(block.header);
    s.prime = block.header.prime;
    s.provider = block.prime ? block.prime->provider : Address();
    s.ranges = block.ranges.size();
    s.transfers = block.transfers.size();
    s.governance = block.governance.size();
    s.ring_commits = block.ring_commits.size();
    s.ring_payees = block.ring_payees.size();
    s.ring_reveals = batch ? batch->reveals.size() : 0;
    s.ring_blocks = batch ? batch->blocks.size() : 0;
    if (!block.ranges.empty()) {
        s.has_span = true;
        s.span_start = block.ranges.front().accepted_start;
        s.span_end = block.ranges.back().end;
    }
    // Write: txs, events, ranges, then the blocks.ix frame that completes the height.
    // One write per file (the frames are the same as one append each).
    std::vector<std::uint64_t> item_offsets, event_offsets, range_offsets;
    std::vector<Bytes> payloads;
    std::uint64_t offset = 0;
    entry.txs_start = txs_->size();
    for (const auto& t : tx_entries) payloads.push_back(encodeTx(t));
    if (!txs_->appendAll(payloads, item_offsets, error)) return false;
    entry.txs_end = txs_->size();
    entry.events_start = events_->size();
    payloads.clear();
    for (const auto& e : events) payloads.push_back(encodeEvent(e));
    if (!events_->appendAll(payloads, event_offsets, error)) return false;
    entry.events_end = events_->size();
    entry.ranges_start = ranges_->size();
    payloads.clear();
    for (const auto& r : ranges) payloads.push_back(encodeRange(r));
    if (!ranges_->appendAll(payloads, range_offsets, error)) return false;
    entry.ranges_end = ranges_->size();
    if (!blocks_->append(encodeEntry(entry), offset, error)) return false;
    // The height is complete: memory follows.
    if ((h - 1) % kBlockStride == 0) block_marks_.push_back(offset);
    height_ = h;
    txs_end_ = entry.txs_end;
    events_end_ = entry.events_end;
    ranges_end_ = entry.ranges_end;
    for (std::size_t i = 0; i < tx_entries.size(); ++i) items_.emplace(prefix64(tx_entries[i].hash), item_offsets[i]);
    for (std::size_t i = 0; i < events.size(); ++i) by_address_[events[i].address].push_back(event_offsets[i]);
    event_count_ += events.size();
    range_offsets_.insert(range_offsets_.end(), range_offsets.begin(), range_offsets.end());
    if (time != 0) {
        std::uint8_t record[kTimeRecord];
        putLe(record, time, 8);
        putLe(record + 8, timeCheck(h, time), 8);
        std::string ignored;  // times.ix is not derived: a failed write only loses the time
        pwriteAll(times_fd_, record, kTimeRecord, kFileHeader + (h - 1) * kTimeRecord, ignored);
    }
    return true;
}

bool Index::truncate(std::uint64_t height, std::string& error) {
    if (!blocks_) {
        error = "index: not open";
        return false;
    }
    if (height >= height_) return true;
    std::uint64_t offset = 0, next = 0;
    BlockEntry e;
    if (height == 0) {
        offset = kFileHeader;
        e.txs_start = e.events_start = e.ranges_start = kFileHeader;
    } else {
        if (!locate(height + 1, offset, error) || !readEntry(offset, e, next, error)) return false;
    }
    if (!txs_->truncate(e.txs_start, error) || !events_->truncate(e.events_start, error) ||
        !ranges_->truncate(e.ranges_start, error) || !blocks_->truncate(offset, error))
        return false;
    if (::ftruncate(times_fd_, static_cast<off_t>(kFileHeader + height * kTimeRecord)) != 0) {
        error = std::string("truncate times.ix: ") + std::strerror(errno);
        return false;
    }
    const std::string dir = dir_;
    return open(dir, error);  // the offsets in memory, again from the files
}

bool Index::sync(std::string& error) {
    if (!blocks_) return true;
    if (times_fd_ >= 0) ::fsync(times_fd_);
    return txs_->sync(error) && events_->sync(error) && ranges_->sync(error) && blocks_->sync(error);
}

// ---------------------------------------------------------------- reads

bool Index::readEntry(std::uint64_t offset, BlockEntry& out, std::uint64_t& next, std::string& error) const {
    Bytes payload;
    if (!blocks_->read(offset, payload, next, error)) return false;
    if (!decodeEntry(payload, out)) {
        error = "blocks.ix: bad entry at offset " + std::to_string(offset);
        return false;
    }
    return true;
}

bool Index::locate(std::uint64_t height, std::uint64_t& offset, std::string& error) const {
    if (height < 1 || height > height_) {
        error = "height " + std::to_string(height) + " is not indexed (index height " + std::to_string(height_) + ")";
        return false;
    }
    const std::uint64_t k = (height - 1) / kBlockStride;
    if (k >= block_marks_.size()) {
        error = "index: no mark for height " + std::to_string(height);
        return false;
    }
    offset = block_marks_[k];
    for (std::uint64_t h = k * kBlockStride + 1; h < height; ++h) {
        Bytes payload;
        std::uint64_t next = 0;
        if (!blocks_->read(offset, payload, next, error)) return false;
        offset = next;
    }
    return true;
}

bool Index::entry(std::uint64_t height, BlockEntry& out, std::string& error) const {
    std::uint64_t offset = 0, next = 0;
    if (!locate(height, offset, error) || !readEntry(offset, out, next, error)) return false;
    if (out.summary.height != height) {
        error = "blocks.ix: height " + std::to_string(out.summary.height) + " where " + std::to_string(height) + " was expected";
        return false;
    }
    out.summary.local_time = timeOf(height);  // local, approximate (not derived)
    return true;
}

std::uint64_t Index::timeOf(std::uint64_t height) const {
    if (times_fd_ < 0 || height < 1) return 0;
    std::uint8_t record[kTimeRecord];
    if (!preadAll(times_fd_, record, kTimeRecord, kFileHeader + (height - 1) * kTimeRecord)) return 0;
    const std::uint64_t time = getLe(record, 8);
    if (time == 0 || getLe(record + 8, 8) != timeCheck(height, time)) return 0;
    return time;
}

bool Index::findBlock(const Hash256& hash, std::uint64_t& height, std::string& error) const {
    bool found = false;
    std::uint64_t end = 0;
    const bool ok = blocks_->scan(
        UINT64_MAX,
        [&](std::uint64_t, const Bytes& payload, std::string& why) {
            BlockEntry e;
            if (!decodeEntry(payload, e)) {
                why = "blocks.ix: bad entry";
                return false;
            }
            if (e.summary.hash != hash) return true;
            height = e.summary.height;
            found = true;
            return false;  // stop
        },
        end, error);
    if (found) return true;
    if (ok) error = "no block with this hash";
    return false;
}

bool Index::heightOfPrime(const Integer& p, std::uint64_t& height, std::string& error) const {
    std::uint64_t lo = 1, hi = height_;  // closing primes increase with the height
    while (lo <= hi) {
        const std::uint64_t mid = lo + (hi - lo) / 2;
        BlockEntry e;
        if (!entry(mid, e, error)) return false;
        if (e.summary.prime == p) {
            height = mid;
            return true;
        }
        if (e.summary.prime < p) lo = mid + 1;
        else if (mid == 1) break;
        else hi = mid - 1;
    }
    error = p.get_str() + " is not a closing prime of an indexed block";
    return false;
}

bool Index::items(const Hash256& hash, std::vector<TxEntry>& out, std::string& error) const {
    out.clear();
    const auto range = items_.equal_range(prefix64(hash));
    for (auto it = range.first; it != range.second; ++it) {
        Bytes payload;
        std::uint64_t next = 0;
        TxEntry t;
        if (!txs_->read(it->second, payload, next, error)) return false;
        if (!decodeTx(payload, t)) {
            error = "txs.ix: bad entry";
            return false;
        }
        if (t.hash == hash) out.push_back(t);
    }
    return true;
}

bool Index::event(std::uint64_t offset, query::Event& out, std::string& error) const {
    Bytes payload;
    std::uint64_t next = 0;
    if (!events_->read(offset, payload, next, error)) return false;
    if (!decodeEvent(payload, out)) {
        error = "events.ix: bad entry at offset " + std::to_string(offset);
        return false;
    }
    return true;
}

bool Index::eventsAt(std::uint64_t height, std::vector<query::Event>& out, std::string& error) const {
    out.clear();
    BlockEntry e;
    if (!entry(height, e, error)) return false;
    for (std::uint64_t offset = e.events_start; offset < e.events_end;) {
        Bytes payload;
        std::uint64_t next = 0;
        query::Event ev;
        if (!events_->read(offset, payload, next, error)) return false;
        if (!decodeEvent(payload, ev)) {
            error = "events.ix: bad entry at offset " + std::to_string(offset);
            return false;
        }
        out.push_back(std::move(ev));
        offset = next;
    }
    return true;
}

const std::vector<std::uint64_t>* Index::eventsOf(const Address& address) const {
    const auto it = by_address_.find(address);
    return it == by_address_.end() ? nullptr : &it->second;
}

bool Index::rangeContaining(const Integer& n, RangeEntry& out, bool& found, std::string& error) const {
    found = false;
    // The last range whose start is <= n (ranges follow each other in order of start).
    std::size_t lo = 0, hi = range_offsets_.size();
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo) / 2;
        Bytes payload;
        std::uint64_t next = 0;
        RangeEntry r;
        if (!ranges_->read(range_offsets_[mid], payload, next, error)) return false;
        if (!decodeRange(payload, r)) {
            error = "ranges.ix: bad entry";
            return false;
        }
        if (r.start <= n) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return true;
    Bytes payload;
    std::uint64_t next = 0;
    if (!ranges_->read(range_offsets_[lo - 1], payload, next, error)) return false;
    if (!decodeRange(payload, out)) {
        error = "ranges.ix: bad entry";
        return false;
    }
    found = n <= out.end;
    return true;
}

std::uint64_t Index::bytes() const {
    if (!blocks_) return 0;
    return blocks_->size() + txs_->size() + events_->size() + ranges_->size();
}

std::uint64_t Index::memoryBytes() const {
    // 8 bytes per event offset, about 48 per address and per item (hash table nodes), 8 per range and mark.
    return event_count_ * 8 + by_address_.size() * 48 + items_.size() * 48 + range_offsets_.size() * 8 + block_marks_.size() * 8;
}

// ---------------------------------------------------------------- align, extend, rebuild

namespace {

bool storedBlock(const Engine& source, std::uint64_t h, Block& block, std::optional<RingBatch>& batch, std::string& error) {
    Bytes raw;
    std::optional<Bytes> raw_batch;
    if (!source.storedHeight(h, raw, raw_batch, error)) return false;
    const Limits& limits = source.policy().limits;
    std::string inner;
    if (!decode(raw, block, limits, inner)) {
        error = "the stored block at height " + std::to_string(h) + ": " + inner;
        return false;
    }
    batch.reset();
    if (raw_batch) {
        RingBatch b;
        if (!decode(*raw_batch, b, limits.max_text, inner)) {
            error = "the stored ring batch at height " + std::to_string(h) + ": " + inner;
            return false;
        }
        batch = std::move(b);
    }
    return true;
}

}  // namespace

bool alignIndex(const Engine& source, Index& index, std::string& error) {
    if (index.height() > source.height() && !index.truncate(source.height(), error)) return false;
    // The highest indexed height whose hash is the store's: matching is a prefix property (hash chain), so a
    // binary search over [0, index.height()] finds it.
    auto matches = [&](std::uint64_t h, bool& same) {
        Index::BlockEntry e;
        Block block;
        std::optional<RingBatch> batch;
        if (!index.entry(h, e, error) || !storedBlock(source, h, block, batch, error)) return false;
        same = blockHash(block.header) == e.summary.hash;
        return true;
    };
    std::uint64_t lo = 0, hi = index.height();  // lo matches (height 0: nothing), the answer is in [lo, hi]
    bool same = false;
    if (hi == 0) return true;
    if (!matches(hi, same)) return false;
    if (same) return true;
    --hi;  // hi does not match
    while (lo < hi) {
        const std::uint64_t mid = lo + (hi - lo + 1) / 2;
        if (!matches(mid, same)) return false;
        if (same) lo = mid;
        else hi = mid - 1;
    }
    return index.truncate(lo, error);
}

bool extendIndex(const Engine& source, const Genesis& genesis, Index& index, const std::string& scratch_dir,
                 const std::function<void(const std::string&)>& log, std::string& error) {
    const std::uint64_t top = source.height();
    if (index.height() > top) {
        error = "extend: the index (height " + std::to_string(index.height()) + ") is above the store (" + std::to_string(top) + ")";
        return false;
    }
    if (index.height() == top) return true;
    std::error_code ec;
    fs::remove_all(scratch_dir, ec);
    fs::create_directories(scratch_dir, ec);
    if (ec) {
        error = "create " + scratch_dir + ": " + ec.message();
        return false;
    }
    Policy policy = source.policy();
    policy.report_changes = true;
    bool ok = false;
    {
        auto engine = Engine::open(scratch_dir, policy, genesis, error);
        if (!engine) {
            error = "the scratch engine: " + error;
        } else {
            ok = true;
            for (const auto& b : engine->blocks())  // the genesis seeds (heights 1 and 2)
                if (ok && b.header.height <= 2 && b.header.height == index.height() + 1)
                    ok = index.add(*engine, b, std::nullopt, 0, error);
            const std::uint64_t from = index.height();
            for (std::uint64_t h = 3; ok && h <= top; ++h) {
                Block block;
                std::optional<RingBatch> batch;
                if (!storedBlock(source, h, block, batch, error)) {
                    ok = false;
                } else if (!engine->applyFetchedHeight(batch, block, error)) {
                    error = "height " + std::to_string(h) + " does not replay: " + error;
                    ok = false;
                } else if (h > from) {
                    ok = index.add(*engine, block, batch, 0, error);
                }
                if (log && h % 10000 == 0)
                    log("index: replayed height " + std::to_string(h) + " of " + std::to_string(top) + " (indexing from " +
                        std::to_string(from + 1) + ")");
            }
            if (ok) ok = index.sync(error);
        }
    }  // the scratch engine is closed before its directory goes
    fs::remove_all(scratch_dir, ec);
    return ok;
}

bool rebuildIndex(const Engine& source, const Genesis& genesis, const std::string& dir, const std::string& scratch_dir,
                  const std::function<void(const std::string&)>& log, std::string& error) {
    std::error_code ec;
    fs::remove_all(scratch_dir, ec);
    fs::create_directories(scratch_dir, ec);
    if (ec) {
        error = "create " + scratch_dir + ": " + ec.message();
        return false;
    }
    {
        Index index;
        if (!index.open(scratch_dir + "/index", error)) return false;
        if (!extendIndex(source, genesis, index, scratch_dir + "/chain", log, error)) {
            error = "rebuild: " + error;
            return false;
        }
    }
    fs::create_directories(dir, ec);
    for (const char* name : {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"}) {
        fs::rename(scratch_dir + "/index/" + name, dir + "/" + name, ec);
        if (ec) {
            error = std::string("rebuild: rename ") + name + ": " + ec.message();
            return false;
        }
    }
    const std::uint64_t keep = kFileHeader + source.height() * kTimeRecord;
    const std::string times = dir + "/times.ix";
    if (fs::exists(times, ec) && fs::file_size(times, ec) > keep) fs::resize_file(times, keep, ec);
    if (const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
    fs::remove_all(scratch_dir, ec);
    if (log) log("reindex: rebuilt the index up to height " + std::to_string(source.height()));
    return true;
}

int reindexCommand(const Config& config) {
    if (!config.index) {
        std::cerr << "reindex: " << config.path << " has no 'index = true'\n";
        return 1;
    }
    const int lock = ::open((config.data_dir + "/LOCK").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || ::flock(lock, LOCK_EX | LOCK_NB) != 0) {
        std::cerr << "reindex: another process is using " << config.data_dir << " (stop the follower first)\n";
        if (lock >= 0) ::close(lock);
        return 1;
    }
    std::string error;
    GenesisFile g;
    if (!readGenesisFile(config.genesis_path, g, error)) {
        std::cerr << "reindex: " << error << "\n";
        ::close(lock);
        return 1;
    }
    auto log = [](const std::string& text) { std::cerr << text << std::endl; };
    int rc = 0;
    try {
        auto source = Engine::open(config.data_dir + "/chain", policyFor(g), g.genesis, error);
        if (!source) {
            std::cerr << "reindex: cannot open the chain store: " << error << "\n";
            rc = 1;
        } else if (!rebuildIndex(*source, g.genesis, config.data_dir + "/index", config.data_dir + "/index.rebuild", log, error)) {
            std::cerr << "reindex: " << error << "\n";
            rc = 1;
        } else {
            Index index;
            if (!index.open(config.data_dir + "/index", error)) {
                std::cerr << "reindex: the rebuilt index does not open: " << error << "\n";
                rc = 1;
            } else {
                std::cout << "reindex: height " << index.height() << ", " << index.eventCount() << " events, " << index.bytes()
                          << " bytes\n";
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "reindex: " << e.what() << "\n";
        rc = 2;
    }
    ::close(lock);
    return rc;
}

}  // namespace primechain::next::validator
