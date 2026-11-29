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

#include <string>

namespace primechain::next::consensus {

// The state file's body (no certificates). Decoding checks every network ID inside against `network_id`.
Bytes encodeDurable(const Durable& durable);
bool decodeDurable(const Bytes& data, Durable& out, const std::string& network_id, std::string& error);

class DurableFile {
public:
    // `found` is false when neither file exists (a node that has never run).
    bool open(const std::string& directory, const std::string& network_id, bool& found, std::string& error);
    bool load(Durable& out, std::string& error) const;  // after open() with found == true
    // Writes the state file if it changed since the last save, and appends the certificates above the
    // last one written; flushed to disk before returning (then messages may leave).
    bool save(const Durable& durable, std::string& error);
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
