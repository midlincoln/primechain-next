// A3.2 N4: block files and catch-up. See blocks.hpp and docs/validator-program.md.
#include "blocks.hpp"

#include "primechain_next/merkle.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

namespace primechain::next::validator {

namespace {

constexpr std::uint64_t kBackoffMinMs = 1000;
constexpr std::uint64_t kBackoffMaxMs = 30000;
constexpr std::size_t kReadPerTurn = 8u << 20;
constexpr std::uint64_t kProbeHeights = 64;  // F6: heights compared per request when looking for the common height

const consensus::Crypto& crypto() {
    static const consensus::Crypto c = consensus::mldsa();
    return c;
}

std::string shortHash(const Hash256& h) { return hex(h).substr(0, 16); }

}  // namespace

// ---------------------------------------------------------------- the server side

bool buildChunk(const Engine& engine, const consensus::SealFile* seals, const std::function<bool(std::uint64_t)>& serve_seal,
                std::uint64_t from, std::uint64_t count, std::size_t target_bytes, std::size_t limit_bytes, Bytes& body,
                std::uint64_t& items, std::string& error) {
    from = std::max<std::uint64_t>(from, 1);
    std::vector<wire::RawChainItem> list;
    std::size_t total = 64;  // the counts
    items = 0;
    for (std::uint64_t h = from; h <= engine.height() && items < count; ++h) {
        wire::RawChainItem item;
        if (!engine.storedHeight(h, item.block, item.ring_batch, error)) return false;
        if (seals && seals->has(h) && serve_seal(h)) {
            Bytes raw;
            if (!seals->readRaw(h, raw, error)) return false;
            item.seal = std::move(raw);
        }
        const std::size_t size = item.size();
        if (total + size > limit_bytes) break;               // never above the side's limit
        if (items > 0 && total + size > target_bytes) break;  // at least one height per chunk
        total += size;
        list.push_back(std::move(item));
        ++items;
    }
    body = wire::encodeChunkBody(from, list);
    return true;
}

// ---------------------------------------------------------------- the client side

Catchup::Catchup(CatchupSettings settings, Hooks hooks) : settings_(std::move(settings)), hooks_(std::move(hooks)) {
    for (const auto& p : settings_.peers) {
        Peer peer;
        peer.at = p;
        peers_.push_back(peer);
    }
}

Catchup::~Catchup() {
    closeSession();
    if (staging_fd_ >= 0) ::close(staging_fd_);
}

void Catchup::refreshContext() {
    const Engine& e = engine();
    if (e.height() + 1 == context_height_) return;
    context_ = wire::makeContext(settings_.network_id, wire::kBlockFiles, e.parameters(), e.height() + 1);
    context_height_ = e.height() + 1;
}

void Catchup::setFetching(bool on, std::uint64_t now) {
    if (fetching_ == on) return;
    fetching_ = on;
    closeSession();
    if (!applying_) discardStaging();
    searching_ = false;
    rollback_to_.reset();
    rest_.clear();
    answered_.clear();
    next_poll_ = now;
}

std::uint64_t Catchup::bestPeerHeight() const {
    std::uint64_t best = 0;
    for (const auto& p : peers_)
        if (p.known && p.banned_until == 0) best = std::max(best, p.height);
    return best;
}

std::size_t Catchup::peersInStep(std::uint64_t gap) const {
    const std::uint64_t best = bestPeerHeight();
    std::size_t n = 0;
    for (const auto& p : peers_)
        if (p.known && p.banned_until == 0 && p.height + gap > best) ++n;
    return n;
}

bool Catchup::caughtUp() const {
    if (halted_) return false;
    if (applying_ || !staged_.empty() || searching_ || fd_ >= 0) return false;
    const std::uint64_t mine = hooks_.engine().height();
    for (std::size_t i = 0; i < peers_.size(); ++i) {
        const Peer& p = peers_[i];
        if (p.banned_until != 0) continue;  // a dropped peer does not hold the others back
        if (!answered_.count(i)) return false;
        if (p.known && p.height > mine && p.retry_at == 0) return false;
    }
    return true;
}

void Catchup::progress() { answered_.clear(); }

void Catchup::closeSession() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    connecting_ = false;
    want_ = Want::None;
    out_.clear();
    out_sent_ = 0;
    head_got_ = 0;
    body_.clear();
    body_.shrink_to_fit();
    body_got_ = 0;
}

void Catchup::discardStaging() {
    staged_.clear();
    staging_end_ = 0;
    segment_seal_.reset();
    if (staging_fd_ >= 0 && ::ftruncate(staging_fd_, 0) != 0) {
        ::close(staging_fd_);
        staging_fd_ = -1;
    }
}

void Catchup::connect(std::uint64_t now) {
    if (peers_.empty()) { next_poll_ = now + 1000; return; }
    // Round-robin over usable peers; while fetching, peers that have not answered since the last
    // applied height first.
    std::optional<std::size_t> chosen;
    for (int pass = 0; pass < 2 && !chosen; ++pass)
        for (std::size_t k = 0; k < peers_.size(); ++k) {
            const std::size_t i = (cursor_ + k) % peers_.size();
            Peer& p = peers_[i];
            if (p.banned_until > now || p.retry_at > now) continue;
            if (pass == 0 && fetching_ && answered_.count(i)) continue;
            chosen = i;
            break;
        }
    if (!chosen) {
        std::uint64_t soonest = now + 1000;
        for (const auto& p : peers_) soonest = std::min(soonest, std::max(p.banned_until, p.retry_at));
        next_poll_ = std::max(soonest, now + 50);
        return;
    }
    peer_ = *chosen;
    cursor_ = peer_ + 1;
    Peer& p = peers_[peer_];
    if (p.banned_until != 0 && p.banned_until <= now) {
        p.banned_until = 0;
        hooks_.log("catch-up: peer " + p.at.text() + " may be used again");
    }
    refreshContext();
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { next_poll_ = now + 1000; return; }
    const int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(p.at.port);
    ::inet_pton(AF_INET, p.at.host.c_str(), &addr.sin_addr);
    fd_ = fd;
    last_progress_ = now;
    ++stats_.sessions;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) {
        connecting_ = false;
        want_ = Want::Status;
        send(wire::StatusRequest{}, now);
    } else if (errno == EINPROGRESS) {
        connecting_ = true;
    } else {
        fail(std::string("connect: ") + std::strerror(errno), now);
    }
}

void Catchup::fail(const std::string& why, std::uint64_t now) {
    Peer& p = peers_[peer_];
    if (p.failures++ % 20 == 0 || p.last_error != why) hooks_.log("catch-up: peer " + p.at.text() + ": " + why);
    p.last_error = why;
    p.retry_at = now + p.backoff;
    p.backoff = std::min(p.backoff * 2, kBackoffMaxMs);
    ++stats_.failures;
    answered_.insert(peer_);
    closeSession();
    if (!applying_) discardStaging();
    searching_ = false;
    rollback_to_.reset();
    rest_.clear();
    next_poll_ = now;
}

void Catchup::ban(const std::string& why, std::uint64_t now) {
    Peer& p = peers_[peer_];
    p.banned_until = now + settings_.ban_ms;
    ++p.bad;
    ++stats_.bad;
    p.last_error = why;
    hooks_.log("catch-up: dropped peer " + p.at.text() + " for " + std::to_string(settings_.ban_ms / 1000) +
               " s: it served a bad block: " + why);
    answered_.insert(peer_);
    closeSession();
    applying_ = false;  // what is staged came from this peer and is not applied further
    discardStaging();
    searching_ = false;
    rollback_to_.reset();
    rest_.clear();
    next_poll_ = now;
}

void Catchup::endSession(std::uint64_t now, bool rotate) {
    closeSession();
    if (!applying_) discardStaging();
    searching_ = false;
    rollback_to_.reset();
    rest_.clear();
    bool others = false;
    for (std::size_t i = 0; i < peers_.size(); ++i)
        if (!answered_.count(i) && usable(peers_[i], now)) others = true;
    next_poll_ = (rotate && fetching_ && others) ? now : now + settings_.poll_ms;
}

void Catchup::send(const wire::Message& m, std::uint64_t now) {
    Bytes frame;
    std::string error;
    refreshContext();
    if (!wire::encodeFrame(m, context_, frame, error)) { fail("cannot frame a request: " + error, now); return; }
    out_.insert(out_.end(), frame.begin(), frame.end());
    flushOut(now);
}

void Catchup::flushOut(std::uint64_t now) {
    while (fd_ >= 0 && !connecting_ && out_sent_ < out_.size()) {
        const ssize_t n = ::send(fd_, out_.data() + out_sent_, out_.size() - out_sent_, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            fail(std::string("send: ") + std::strerror(errno), now);
            return;
        }
        out_sent_ += static_cast<std::size_t>(n);
    }
    if (out_sent_ == out_.size()) {
        out_.clear();
        out_sent_ = 0;
    }
}

// F6: local blocks above `fork` may be rolled back only if none of them is certified here. Otherwise two
// certified chains conflict (a quorum signed both, or old keys leaked, A3-3): a safety fault. Nothing is
// rolled back or switched; catch-up halts and the evidence is kept for the operator.
bool Catchup::fault(std::uint64_t fork, std::uint64_t tip, const wire::ChainItem& peer_item, std::uint64_t now) {
    if (!hooks_.certified_above) return false;
    const auto local = hooks_.certified_above(fork, tip);
    if (!local) return false;
    const std::uint64_t h = peer_item.block.header.height;
    std::string summary = "two certified chains conflict above height " + std::to_string(fork) + ": local " + *local + "; peer " +
                          peers_[peer_].at.text() + " block " + std::to_string(h) + " " + shortHash(blockHash(peer_item.block.header));
    if (peer_item.seal)
        summary += " sealed by certificate (h=" + std::to_string(peer_item.seal->certificate.id.h) + ", k=" +
                   std::to_string(peer_item.seal->certificate.id.k) + ", round " + std::to_string(peer_item.seal->certificate.round) +
                   ", value " + shortHash(peer_item.seal->certificate.value) + ", " +
                   std::to_string(peer_item.seal->certificate.signatures.size()) + " signatures)";
    halted_ = true;
    if (hooks_.safety_fault) hooks_.safety_fault(summary, peer_item);  // before rest_ (which may hold peer_item) is cleared
    closeSession();
    applying_ = false;
    discardStaging();
    searching_ = false;
    rollback_to_.reset();
    rest_.clear();
    next_poll_ = UINT64_MAX;
    (void)now;
    return true;
}

void Catchup::poll(std::vector<pollfd>& fds, std::uint64_t now, std::uint64_t& wake) {
    if (halted_) return;
    if (applying_) wake = now;  // verified heights wait to be applied
    if (fd_ < 0) {
        if (!applying_ && now >= next_poll_) connect(now);
        if (fd_ < 0) {
            wake = std::min(wake, std::max(next_poll_, now));
            return;
        }
    }
    if (!applying_ && rest_pos_ >= rest_.size() && now - last_progress_ > settings_.timeout_ms) {
        fail("no progress for " + std::to_string(settings_.timeout_ms) + " ms", now);
        wake = std::min(wake, std::max(next_poll_, now));
        return;
    }
    short events = 0;
    if (connecting_ || !out_.empty()) events |= POLLOUT;
    if (!connecting_ && !applying_) events |= POLLIN;
    fds.push_back({fd_, events, 0});
    wake = std::min(wake, last_progress_ + settings_.timeout_ms + 1);
}

void Catchup::serve(const std::vector<pollfd>& fds, std::size_t from, std::size_t to, std::uint64_t now) {
    if (halted_) return;
    if (applying_) applyStaged(now);
    for (std::size_t i = from; i < to && fd_ >= 0; ++i) {
        if (fds[i].fd != fd_ || !fds[i].revents) continue;
        const short re = fds[i].revents;
        if (connecting_) {
            int err = 0;
            socklen_t len = sizeof err;
            ::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &err, &len);
            if (err != 0) { fail(std::string("connect: ") + std::strerror(err), now); return; }
            connecting_ = false;
            last_progress_ = now;
            want_ = Want::Status;
            send(wire::StatusRequest{}, now);
            return;
        }
        if (re & POLLOUT) flushOut(now);
        if (fd_ >= 0 && (re & (POLLIN | POLLHUP | POLLERR))) readSession(now);
    }
}

void Catchup::readSession(std::uint64_t now) {
    std::uint8_t buffer[1 << 16];
    std::size_t total = 0;
    while (fd_ >= 0 && !applying_ && total < kReadPerTurn) {
        const ssize_t n = ::recv(fd_, buffer, sizeof buffer, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            fail(std::string("receive: ") + std::strerror(errno), now);
            return;
        }
        if (n == 0) { fail("closed by the peer", now); return; }
        total += static_cast<std::size_t>(n);
        stats_.bytes += static_cast<std::uint64_t>(n);
        last_progress_ = now;
        std::size_t at = 0;
        while (at < static_cast<std::size_t>(n) && fd_ >= 0) {
            if (head_got_ < wire::kHeaderBytes) {
                const std::size_t take = std::min(wire::kHeaderBytes - head_got_, static_cast<std::size_t>(n) - at);
                std::memcpy(head_ + head_got_, buffer + at, take);
                head_got_ += take;
                at += take;
                std::uint32_t length = 0;
                wire::Refusal r = wire::Refusal::None;
                if (head_got_ >= wire::kLengthBytes) r = wire::checkLength(head_, context_, length);
                if (r == wire::Refusal::None && head_got_ == wire::kHeaderBytes) r = wire::checkHeader(head_, context_, header_);
                if (r != wire::Refusal::None) { fail(std::string("refused frame: ") + wire::refusalName(r), now); return; }
                if (head_got_ < wire::kHeaderBytes) continue;
                const auto type = static_cast<wire::Type>(header_.type);
                const bool expected = (want_ == Want::Status && type == wire::Type::Status) ||
                                      (want_ == Want::Chunk && type == wire::Type::BlocksChunk);
                if (!expected) { fail(std::string("unexpected ") + wire::typeInfo(header_.type)->name, now); return; }
                body_.assign(header_.body_bytes, 0);
                body_got_ = 0;
            }
            if (body_got_ < body_.size()) {
                const std::size_t take = std::min(body_.size() - body_got_, static_cast<std::size_t>(n) - at);
                std::memcpy(body_.data() + body_got_, buffer + at, take);
                body_got_ += take;
                at += take;
            }
            if (body_got_ == body_.size()) {
                wire::Message m;
                std::string error;
                const wire::Refusal r = wire::decodeBody(header_, body_, context_, m, error);
                head_got_ = 0;
                body_.clear();
                body_.shrink_to_fit();
                body_got_ = 0;
                if (r != wire::Refusal::None) {
                    // A chunk that does not decode is a bad block (it is the peer's data, not a limit of ours).
                    ban(std::string("undecodable ") + (want_ == Want::Chunk ? "chunk" : "status") + ": " + wire::refusalName(r) +
                            " " + error,
                        now);
                    return;
                }
                if (at < static_cast<std::size_t>(n)) { fail("bytes after the reply", now); return; }
                onMessage(m, now);
                return;  // one reply per request: nothing else is read until the next request
            }
        }
    }
}

void Catchup::onMessage(wire::Message& m, std::uint64_t now) {
    want_ == Want::Status ? onStatus(std::get<wire::Status>(m), now) : onChunk(std::get<wire::BlocksChunk>(m), now);
}

std::optional<Hash256> Catchup::localHash(std::uint64_t height) {
    const Engine& e = engine();
    if (height > e.height()) return std::nullopt;
    if (height == e.height()) return e.tip();
    Bytes raw;
    std::optional<Bytes> batch;
    std::string error;
    Block b;
    if (!e.storedHeight(height, raw, batch, error)) return std::nullopt;
    Limits limits;  // our own store: the hard bounds
    if (!decode(raw, b, limits, error)) return std::nullopt;
    return blockHash(b.header);
}

void Catchup::onStatus(const wire::Status& s, std::uint64_t now) {
    Peer& p = peers_[peer_];
    if (s.genesis != settings_.genesis_hash) {
        ban("another genesis " + shortHash(s.genesis), now);
        return;
    }
    p.height = s.height;
    p.tip = s.tip;
    p.known = true;
    p.backoff = kBackoffMinMs;
    p.retry_at = 0;
    const std::uint64_t mine = engine().height();
    if (!fetching_) {
        answered_.insert(peer_);
        endSession(now, false);
        return;
    }
    if (s.height > mine) {
        requestNext(now);
        return;
    }
    // Not ahead: the same block at its height, or a conflict (F6).
    if (s.height >= 3) {
        const auto local = localHash(s.height);
        if (local && *local != s.tip) {
            hooks_.log("catch-up: the local block at height " + std::to_string(s.height) + " (" + shortHash(*local) +
                       ") differs from peer " + p.at.text() + "'s tip (" + shortHash(s.tip) + "); looking for the common height");
            searching_ = true;
            search_top_ = s.height;
            const std::uint64_t lo = search_top_ > kProbeHeights + 2 ? search_top_ - kProbeHeights + 1 : 3;
            want_ = Want::Chunk;
            send(wire::BlocksRequest{lo, search_top_ - lo + 1}, now);
            return;
        }
    }
    answered_.insert(peer_);
    endSession(now, true);
}

void Catchup::requestNext(std::uint64_t now) {
    if (fd_ < 0) return;
    Peer& p = peers_[peer_];
    if (staged_.empty() && !rollback_to_) {
        base_height_ = engine().height();
        base_hash_ = engine().tip();
    }
    const std::uint64_t from = base_height_ + staged_.size() + 1;
    if (from > p.height) {
        if (!staged_.empty())
            hooks_.log("catch-up: peer " + p.at.text() + " has no seal up to its tip " + std::to_string(p.height) + "; " +
                       std::to_string(staged_.size()) + " unverified heights dropped");
        answered_.insert(peer_);
        endSession(now, true);
        return;
    }
    want_ = Want::Chunk;
    send(wire::BlocksRequest{from, settings_.batch}, now);
}

bool Catchup::stage(const wire::ChainItem& item, std::string& error) {
    if (staging_fd_ < 0) {
        staging_fd_ = ::open(settings_.staging_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (staging_fd_ < 0) { error = "cannot open " + settings_.staging_path + ": " + std::strerror(errno); return false; }
    }
    Writer w;
    w.bytes(encode(item.block));
    w.u8(item.ring_batch ? 1 : 0);
    if (item.ring_batch) w.bytes(encode(*item.ring_batch));
    const Bytes& data = w.data();
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::pwrite(staging_fd_, data.data() + done, data.size() - done, static_cast<off_t>(staging_end_ + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { error = "write " + settings_.staging_path + ": " + std::strerror(errno); return false; }
        done += static_cast<std::size_t>(n);
    }
    staged_.push_back({item.block.header.height, blockHash(item.block.header), item.block.header.previous_hash, staging_end_,
                       data.size()});
    staging_end_ += data.size();
    return true;
}

void Catchup::onChunk(wire::BlocksChunk& c, std::uint64_t now) {
    ++stats_.chunks;
    if (searching_) {
        searchFork(c, now);
        return;
    }
    const std::uint64_t expected = base_height_ + staged_.size() + 1;
    if (c.from_height != expected) { ban("a chunk from height " + std::to_string(c.from_height) + ", asked " + std::to_string(expected), now); return; }
    if (c.items.empty()) {
        fail("nothing at height " + std::to_string(expected) + " (it reported " + std::to_string(peers_[peer_].height) + ")", now);
        return;
    }
    rest_ = std::move(c.items);
    rest_pos_ = 0;
    processRest(now);
}

// The items of the current chunk, in order: each extends the hash chain and is staged; one with a seal
// ends its segment, which is verified and then applied (over several loop turns); then the rest follow.
void Catchup::processRest(std::uint64_t now) {
    while (rest_pos_ < rest_.size()) {
        wire::ChainItem& item = rest_[rest_pos_++];
        const std::uint64_t h = item.block.header.height;
        if (staged_.empty() && !rollback_to_) {
            base_height_ = engine().height();
            base_hash_ = engine().tip();
        }
        if (h != base_height_ + staged_.size() + 1) {
            ban("height " + std::to_string(h) + " out of order", now);
            return;
        }
        const Hash256 previous = staged_.empty() ? base_hash_ : staged_.back().hash;
        if (item.block.header.previous_hash != previous) {
            if (staged_.empty() && !rollback_to_ && h == engine().height() + 1) {
                // F6: the peer's next block does not follow our tip.
                hooks_.log("catch-up: peer " + peers_[peer_].at.text() + "'s block " + std::to_string(h) +
                           " does not follow the local tip " + shortHash(engine().tip()) + "; looking for the common height");
                rest_.clear();
                searching_ = true;
                search_top_ = engine().height();
                const std::uint64_t lo = search_top_ > kProbeHeights + 2 ? search_top_ - kProbeHeights + 1 : 3;
                want_ = Want::Chunk;
                send(wire::BlocksRequest{lo, search_top_ - lo + 1}, now);
                return;
            }
            ban("the hash chain breaks at height " + std::to_string(h), now);
            return;
        }
        std::string error;
        if (!stage(item, error)) { fail("staging: " + error, now); return; }
        if (item.seal) {
            if (!verifySegment(item, now)) return;
            applying_ = true;
            apply_next_ = 0;
            applyStaged(now);
            return;  // resumed by applyStaged when the segment is applied
        }
    }
    rest_.clear();
    rest_pos_ = 0;
    if (fd_ >= 0 && !applying_) requestNext(now);
}

bool Catchup::verifySegment(const wire::ChainItem& last, std::uint64_t now) {
    const Engine& e = engine();
    std::vector<Bytes> keys;
    for (const auto& v : e.validators()) keys.push_back(v.consensus_key);
    const Hash256 digest = e.validatorSetDigest();
    std::string error;
    if (last.block.header.validator_epoch_digest != digest) {
        // The set changed inside the segment, without the seals kept at both sides of a change (A3-3).
        fail("cannot verify height " + std::to_string(last.block.header.height) +
                 ": it is signed by another validator set than the local state's, with no seal at the change",
             now);
        return false;
    }
    if (!consensus::checkSeal(last.block, *last.seal, keys, digest, settings_.network_id, crypto(), error)) {
        ban(error, now);
        return false;
    }
    ++stats_.seals;
    segment_seal_ = *last.seal;
    segment_anchor_ = {last.seal->certificate, keys, digest};
    if (rollback_to_) {
        const std::uint64_t fork = *rollback_to_;
        if (fault(fork, engine().height(), last, now)) return false;  // certified local blocks: never rolled back
        hooks_.log("catch-up: peer " + peers_[peer_].at.text() + "'s chain above height " + std::to_string(fork) +
                   " is certified up to " + std::to_string(last.block.header.height) + "; rolling back the local blocks above " +
                   std::to_string(fork) + " (F6)");
        if (!hooks_.rollback(fork, error)) {
            fail("rollback to " + std::to_string(fork) + ": " + error, now);
            return false;
        }
        ++stats_.rollbacks;
        rollback_to_.reset();
        context_height_ = UINT64_MAX;
        if (engine().height() != fork) {
            fail("the rollback left the store at height " + std::to_string(engine().height()), now);
            return false;
        }
    }
    return true;
}

void Catchup::applyStaged(std::uint64_t now) {
    const std::uint64_t start = now;
    auto elapsed = [&] {
        timespec ts{};
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
        const std::uint64_t t = static_cast<std::uint64_t>(ts.tv_sec) * 1000 + static_cast<std::uint64_t>(ts.tv_nsec) / 1000000;
        return t > start ? t - start : 0;
    };
    timespec t0{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    refreshContext();
    while (applying_ && apply_next_ < staged_.size()) {
        if (apply_next_ > 0 && elapsed() >= settings_.apply_ms) break;
        const Staged& s = staged_[apply_next_];
        Bytes data(s.length);
        std::size_t done = 0;
        while (done < data.size()) {
            const ssize_t n = ::pread(staging_fd_, data.data() + done, data.size() - done, static_cast<off_t>(s.offset + done));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            done += static_cast<std::size_t>(n);
        }
        Reader r(data, 64);
        Bytes raw;
        std::uint8_t has_batch = 0;
        Block block;
        std::optional<RingBatch> batch;
        std::string error;
        bool ok = done == data.size() && r.bytes(raw, data.size()) && decode(raw, block, context_.decode_limits, error) &&
                  r.u8(has_batch) && has_batch <= 1;
        if (ok && has_batch) {
            RingBatch b;
            ok = r.bytes(raw, data.size()) && decode(raw, b, context_.decode_limits.max_text, error);
            batch = std::move(b);
        }
        if (!ok || !r.done()) {
            applying_ = false;
            fail("the staging file cannot be read back: " + error, now);
            return;
        }
        const Hash256 digest = engine().validatorSetDigest();
        bool conflict = false;
        if (!engine().applyFetchedHeight(batch, block, error, &conflict)) {
            if (conflict && apply_next_ == 0) {
                // F6: the ring batch this store applied for its open block is not the certified one. It is
                // rolled back only if this node holds no certificate for the open block (its decision).
                {
                    wire::ChainItem peer_item{block, batch, segment_seal_};
                    if (fault(engine().height(), engine().height() + 1, peer_item, now)) return;
                }
                hooks_.log("catch-up: " + error + "; rolling it back (F6)");
                applying_ = false;
                std::string why;
                if (!hooks_.rollback(engine().height(), why)) { fail("rollback: " + why, now); return; }
                ++stats_.rollbacks;
                context_height_ = UINT64_MAX;
                fail("the local ring batch was rolled back; fetching again", now);
                peers_[peer_].retry_at = 0;
                peers_[peer_].backoff = kBackoffMinMs;
                return;
            }
            ban("height " + std::to_string(s.height) + " does not verify: " + error, now);
            return;
        }
        ++stats_.applied;
        if (hooks_.applied) hooks_.applied(block, batch);
        if (engine().validatorSetDigest() != digest && hooks_.set_change) hooks_.set_change(s.height);
        ++apply_next_;
        progress();
    }
    timespec t1{};
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    stats_.apply_s += static_cast<double>(t1.tv_sec - t0.tv_sec) + static_cast<double>(t1.tv_nsec - t0.tv_nsec) / 1e9;
    last_progress_ = now;
    if (!applying_ || apply_next_ < staged_.size()) return;
    // The segment is applied: its last height is the new anchor.
    applying_ = false;
    const std::uint64_t height = staged_.back().height;
    if (now - last_log_ >= 5000 || height == peers_[peer_].height) {
        const std::uint64_t done = stats_.applied - logged_applied_;
        const double s = stats_.apply_s - logged_apply_s_;
        hooks_.log("catch-up: at height " + std::to_string(height) + " of " + std::to_string(peers_[peer_].height) + " (peer " +
                   peers_[peer_].at.text() + "), " + std::to_string(done) + " heights applied in " +
                   std::to_string(static_cast<std::uint64_t>(s * 1000)) + " ms");
        last_log_ = now;
        logged_applied_ = stats_.applied;
        logged_apply_s_ = stats_.apply_s;
    }
    anchor_ = segment_anchor_;
    if (hooks_.anchored && segment_seal_) hooks_.anchored(height, *segment_seal_, segment_anchor_);
    discardStaging();
    base_height_ = engine().height();
    base_hash_ = engine().tip();
    context_height_ = UINT64_MAX;
    if (fd_ >= 0) processRest(now);
}

// F6: compares the peer's blocks with the local ones, from the top of the probe down; the highest equal
// height is the common one. Height 2 (the genesis tip) is shared by every chain with this genesis.
void Catchup::searchFork(const wire::BlocksChunk& c, std::uint64_t now) {
    std::optional<std::uint64_t> fork;
    std::uint64_t lowest = search_top_;
    for (auto it = c.items.rbegin(); it != c.items.rend(); ++it) {
        const std::uint64_t h = it->block.header.height;
        lowest = std::min(lowest, h);
        const auto local = localHash(h);
        if (local && *local == blockHash(it->block.header)) {
            fork = h;
            break;
        }
    }
    if (!fork && (c.items.empty() || lowest <= 3)) fork = 2;
    if (!fork) {
        search_top_ = lowest - 1;
        const std::uint64_t lo = search_top_ > kProbeHeights + 2 ? search_top_ - kProbeHeights + 1 : 3;
        send(wire::BlocksRequest{lo, search_top_ - lo + 1}, now);
        return;
    }
    hooks_.log("catch-up: the local chain and peer " + peers_[peer_].at.text() + "'s agree up to height " + std::to_string(*fork) +
               "; the local blocks above it are rolled back once the peer's are verified");
    searching_ = false;
    rollback_to_ = *fork;
    base_height_ = *fork;
    base_hash_ = *localHash(*fork);
    discardStaging();
    requestNext(now);
}

std::string Catchup::statusText(std::uint64_t now) const {
    std::string s;
    s += "catchup: " + std::string(halted_ ? "halted (safety fault)" : fetching_ ? "fetching" : "watching") + "\n";
    s += "catchup_applied: " + std::to_string(stats_.applied) + "\n";
    s += "catchup_apply_s: " + std::to_string(stats_.apply_s) + "\n";
    s += "catchup_staged: " + std::to_string(staged_.size()) + "\n";
    s += "catchup_seals_verified: " + std::to_string(stats_.seals) + "\n";
    s += "catchup_chunks: " + std::to_string(stats_.chunks) + "\n";
    s += "catchup_bytes: " + std::to_string(stats_.bytes) + "\n";
    s += "catchup_sessions: " + std::to_string(stats_.sessions) + "\n";
    s += "catchup_failures: " + std::to_string(stats_.failures) + "\n";
    s += "catchup_bad_peers: " + std::to_string(stats_.bad) + "\n";
    s += "catchup_rollbacks: " + std::to_string(stats_.rollbacks) + "\n";
    s += "catchup_best_peer_height: " + std::to_string(bestPeerHeight()) + "\n";
    for (const auto& p : peers_) {
        std::string state = "ok";
        if (p.banned_until > now) state = "dropped(" + std::to_string((p.banned_until - now + 999) / 1000) + "s)";
        else if (p.retry_at > now) state = "retry(" + std::to_string((p.retry_at - now + 999) / 1000) + "s)";
        s += "catchup_peer: " + p.at.text() + " " + state + " height=" + (p.known ? std::to_string(p.height) : "?") +
             " failures=" + std::to_string(p.failures) + " bad=" + std::to_string(p.bad) +
             (p.last_error.empty() ? "" : " last_error=" + p.last_error) + "\n";
    }
    return s;
}

}  // namespace primechain::next::validator
