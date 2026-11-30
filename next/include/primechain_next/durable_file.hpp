#pragma once
// A3.2 N2: the validator's durable consensus state on disk (persist before send, rule 4; D19).
//
// consensus.dat   "PCNXCONS" || version (1) || 8-byte LE length n || state (n bytes) || SHA3-256(state)
//                 everything in consensus::Durable except the certificates; replaced atomically
//                 (temp file, fsync, rename, fsync of the directory) whenever it changes.
// certs.dat       frames: 8-byte LE length n || first 8 bytes of SHA3-256(the length) || h, k, certificate
//                 (n bytes) || SHA3-256(those n bytes);
//                 append-only, fsynced; rewritten atomically (compacted) once it holds more than twice
//                 the certificates the node still keeps.
//
// Opening refuses a bad magic, version, length or checksum in either file, and a state file without
// a certificate file or the reverse: nothing is silently recreated. The only repair is the one
// certs.dat frame an append left incomplete (the last one), which is truncated away, as for the
// block file. Both files are checked and written by this class only.
#include "primechain_next/consensus.hpp"

#include <functional>
#include <map>
#include <set>
#include <string>


namespace primechain::next::consensus {

// The state file's body (no certificates). Decoding checks every network ID inside against `network_id`.
Bytes encodeDurable(const Durable& durable);
bool decodeDurable(const Bytes& data, Durable& out, const std::string& network_id, std::string& error);

// A3.2 N4: the seals the node keeps (consensus_messages.hpp: the certificate of a block's prime decision,
// its signed closing prime and the certificate the value embedded), so it can serve any kept height to a
// node catching up by block files. Kept for the heights whose certificates are kept (A3-3).
// seals.dat   frames: 8-byte LE length n || first 8 bytes of SHA3-256(the length) || height, seal (n bytes)
//             || SHA3-256(those n bytes); heights strictly increase; append-only, fsynced; rewritten
//             atomically (compacted) once it holds more than twice the heights kept, plus 1,000.
// Opening scans the file (only the index stays in memory: height -> offset); a bad length or checksum
// refuses; the last, incomplete frame of an interrupted append is cut away.
class SealFile {
public:
    bool open(const std::string& directory, std::string& error);
    bool has(std::uint64_t height) const { return index_.count(height) != 0; }
    std::optional<std::uint64_t> last() const {
        return index_.empty() ? std::nullopt : std::optional<std::uint64_t>(index_.rbegin()->first);
    }
    bool read(std::uint64_t height, Seal& out, std::string& error) const;
    bool readRaw(std::uint64_t height, Bytes& seal, std::string& error) const;  // the canonical seal
    bool append(std::uint64_t height, const Seal& seal, std::string& error);    // above last(); fsynced
    // Keeps the heights `keep` says (rewritten atomically) once the file holds more than 2 x kept + 1,000.
    bool compact(const std::function<bool(std::uint64_t)>& keep, std::string& error, bool force = false);
    std::size_t count() const { return index_.size(); }
    std::vector<std::uint64_t> heights() const {
        std::vector<std::uint64_t> out;
        for (const auto& e : index_) out.push_back(e.first);
        return out;
    }
    std::uint64_t bytes() const { return end_; }

private:
    std::string dir_;
    std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> index_;  // height -> (offset, length)
    std::uint64_t end_{0};
};

// A3.2 N4: a validator catching up by block files (chain/catchup.dat). While it exists, the Store is ahead
// of consensus.dat and certs.dat (which are kept, valid up to `fork`): at startup the node catches up
// first and then joins consensus (Node::join), instead of restoring. `keys`/`digest` are the validator set
// that signed the store's tip, from the last seal verified. Replaced atomically; a bad checksum refuses.
struct CatchupMarker {
    std::uint64_t fork{0};  // certificates of consensus.dat/certs.dat at or below this height stay valid
    std::uint64_t tip{0};   // the store's tip when written
    std::vector<Bytes> keys;
    Hash256 digest{};
    std::set<std::uint64_t> set_change_heights;
};
bool writeCatchupMarker(const std::string& directory, const CatchupMarker& marker, std::string& error);
// found = false when there is none.
bool readCatchupMarker(const std::string& directory, CatchupMarker& out, bool& found, std::string& error);
bool removeCatchupMarker(const std::string& directory, std::string& error);

class DurableFile {
public:
    // `found` is false when neither file exists (a node that has never run).
    bool open(const std::string& directory, const std::string& network_id, bool& found, std::string& error);
    bool load(Durable& out, std::string& error) const;  // after open() with found == true
    // Writes the state file if it changed since the last save, and appends the certificates above the
    // last one written; flushed to disk before returning (then messages may leave).
    bool save(const Durable& durable, std::string& error);
    // A3.2 N4: rewrites both files from `durable` (after a catch-up by block files: Node::join).
    bool reset(const Durable& durable, std::string& error);
    std::uint64_t writes() const { return writes_; }    // state-file replacements (statistics)
    std::uint64_t stateBytes() const { return last_.size(); }

private:
    bool appendCertificates(const Durable& durable, std::string& error);
    bool compact(const Durable& durable, std::string& error);
    std::string dir_;
    std::string network_;
    Bytes last_;                    // the state body last written
    std::optional<InstanceId> last_cert_;  // the highest certificate in certs.dat
    std::uint64_t cert_frames_{0};
    std::uint64_t writes_{0};
    std::map<InstanceId, Certificate> loaded_;  // from certs.dat at open
};

}  // namespace primechain::next::consensus
