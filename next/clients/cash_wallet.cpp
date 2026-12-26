#include "cash_wallet.hpp"

#include "primechain_next/merkle.hpp"
#include "primechain_next/stark_spend.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstring>
#include <sstream>

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace primechain::next::cashwallet {
namespace {

void put(Bytes& b, const std::string& s) { b.insert(b.end(), s.begin(), s.end()); }
void put32(Bytes& b, std::uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i))); }
void put64(Bytes& b, std::uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i))); }
std::uint32_t get32(const Bytes& b, std::size_t at) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= std::uint32_t{b[at + i]} << (8 * i);
    return v;
}
cash::NoteKey fourFelts(const Hash256& h) {  // 8 bytes each, reduced mod p: a bias of 2^-33
    cash::NoteKey k{};
    for (int i = 0; i < 4; ++i) {
        std::uint64_t v = 0;
        for (int j = 0; j < 8; ++j) v |= std::uint64_t{h[8 * i + j]} << (8 * j);
        k[i] = static_cast<Felt>(v % cash::kFieldP);
    }
    return k;
}

constexpr const char* kRequestPrefix = "pccashreq1-";
constexpr const char* kNotePrefix = "pccashnote1-";
constexpr const char* kSealPrefix = "pccashseal1-";
constexpr std::size_t kCheckBytes = 4;

std::string seal(const std::string& prefix, Bytes body) {
    Bytes checked;
    put(checked, prefix);
    checked.insert(checked.end(), body.begin(), body.end());
    const Hash256 h = sha3(checked);
    body.insert(body.end(), h.begin(), h.begin() + kCheckBytes);
    return prefix + hex(body);
}
bool unseal(const std::string& prefix, const std::string& what, const std::string& text, Bytes& body, std::string& error) {
    if (text.rfind(prefix, 0) != 0) { error = "not " + what + " (it starts with " + prefix + ")"; return false; }
    if (!unhex(text.substr(prefix.size()), body) || body.size() < kCheckBytes + 12) { error = what + " is damaged or cut short"; return false; }
    const Bytes sum(body.end() - kCheckBytes, body.end());
    body.resize(body.size() - kCheckBytes);
    Bytes checked;
    put(checked, prefix);
    checked.insert(checked.end(), body.begin(), body.end());
    const Hash256 h = sha3(checked);
    if (!std::equal(sum.begin(), sum.end(), h.begin())) { error = what + " is damaged: its check digits do not match"; return false; }
    return true;
}

}  // namespace

// ---------------------------------------------------------------- notes

Hash256 noteSeed(const Bytes& secret_key, const std::string& network_id) {
    Bytes b;
    put(b, "primechain-next/cash-wallet-seed/v1");
    put64(b, network_id.size());
    put(b, network_id);
    b.insert(b.end(), secret_key.begin(), secret_key.end());
    return sha3(b);
}

Secret noteSecret(const Hash256& seed, const Kind& kind, std::uint64_t index) {
    auto part = [&](std::uint8_t which) {
        Bytes b;
        put(b, "primechain-next/cash-wallet-note/v1");
        b.insert(b.end(), seed.begin(), seed.end());
        put32(b, kind.first);
        put32(b, kind.second);
        put64(b, index);
        b.push_back(which);
        return fourFelts(sha3(b));
    };
    return {part(0), part(1)};
}

Digest commitmentOf(const Secret& s, const Kind& k, Felt network) { return cash::noteCommitment(s.key, s.randomness, k.second, k.first, network); }
Digest nullifierOf(const Secret& s, const Kind& k, Felt network) { return cash::noteNullifier(s.key, k.second, k.first, network); }

std::string digestHex(const Digest& d) {
    Bytes b;
    cash::appendDigest(b, d);
    return hex(b);
}

// ---------------------------------------------------------------- texts

std::string encodeRequest(const Request& r) {
    Bytes b;
    put32(b, r.network);
    put32(b, r.kind.first);
    put32(b, r.kind.second);
    for (const auto& l : r.leaves) cash::appendDigest(b, l);
    return seal(kRequestPrefix, b);
}

bool decodeRequest(const std::string& text, Request& out, std::string& error) {
    Bytes b;
    if (!unseal(kRequestPrefix, "a cash request", text, b, error)) return false;
    const std::size_t n = (b.size() - 12) / 32;
    if ((b.size() - 12) % 32 != 0 || n == 0 || n > kMaxCashLeavesPerBlock) { error = "a cash request asks for 1 to 8 notes"; return false; }
    Request r;
    r.network = get32(b, 0);
    r.kind = {get32(b, 4), get32(b, 8)};
    std::set<Digest> seen;
    for (std::size_t i = 0; i < n; ++i) {
        Digest d{};
        if (!cash::readDigest(b.data() + 12 + 32 * i, d)) { error = "the cash request has an impossible note"; return false; }
        if (!seen.insert(d).second) { error = "the cash request names one note twice"; return false; }
        r.leaves.push_back(d);
    }
    out = std::move(r);
    return true;
}

std::string encodeNote(const NoteText& n) {
    Bytes b;
    put32(b, n.network);
    put32(b, n.kind.first);
    put32(b, n.kind.second);
    for (auto v : n.secret.key) put32(b, v);
    for (auto v : n.secret.randomness) put32(b, v);
    return seal(kNotePrefix, b);
}

bool decodeNote(const std::string& text, NoteText& out, std::string& error) {
    Bytes b;
    if (!unseal(kNotePrefix, "a cash note", text, b, error)) return false;
    if (b.size() != 12 + 32) { error = "the cash note has the wrong length"; return false; }
    NoteText n;
    n.network = get32(b, 0);
    n.kind = {get32(b, 4), get32(b, 8)};
    for (int i = 0; i < 4; ++i) {
        n.secret.key[i] = get32(b, 12 + 4 * i);
        n.secret.randomness[i] = get32(b, 28 + 4 * i);
        if (n.secret.key[i] >= cash::kFieldP || n.secret.randomness[i] >= cash::kFieldP) { error = "the cash note has an impossible value"; return false; }
    }
    out = n;
    return true;
}

std::string encodeSeals(const SealText& s) {
    Bytes b;
    put32(b, s.network);
    for (const auto& h : s.seals) b.insert(b.end(), h.begin(), h.end());
    return seal(kSealPrefix, b);
}

bool decodeSeals(const std::string& text, SealText& out, std::string& error) {
    Bytes b;
    if (!unseal(kSealPrefix, "a text of sealed claims", text, b, error)) return false;
    const std::size_t n = (b.size() - 4) / 32;
    if ((b.size() - 4) % 32 != 0 || n == 0 || n > kMaxCashSealsPerTx) { error = "a text of sealed claims holds 1 to 16"; return false; }
    SealText s;
    s.network = get32(b, 0);
    for (std::size_t i = 0; i < n; ++i) {
        Hash256 h{};
        std::copy_n(b.begin() + 4 + 32 * i, 32, h.begin());
        s.seals.push_back(h);
    }
    out = std::move(s);
    return true;
}

Hash256 claimSalt(const Hash256& wallet_seed, const Secret& note, const Address& payee) {
    Bytes b;
    put(b, "primechain-next/cash-claim-salt/v1");
    b.insert(b.end(), wallet_seed.begin(), wallet_seed.end());
    for (auto v : note.key) put32(b, v);
    for (auto v : note.randomness) put32(b, v);
    put(b, payee);
    return sha3(b);
}

// ---------------------------------------------------------------- the record

Record::~Record() {
    if (fd_ >= 0) ::close(fd_);  // the lock goes with it
}

bool Record::open(const std::string& path, std::string& error) {
    fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd_ < 0) { error = "cannot open " + path + ": " + std::strerror(errno); return false; }
    if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) { error = "another cash command is running with this key"; return false; }
    std::string text;
    char buf[65536];
    ssize_t n = 0;
    while ((n = ::read(fd_, buf, sizeof buf)) > 0) text.append(buf, static_cast<std::size_t>(n));
    if (n < 0) { error = "cannot read " + path; return false; }
    existed_ = !text.empty();  // an empty record is no record: a command may have stopped before its first line
    if (!text.empty() && text.back() != '\n' && ::write(fd_, "\n", 1) != 1) { error = "cannot write " + path; return false; }
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) apply(line);
    return true;
}

bool Record::append(const std::string& line, std::string& error) {
    const std::string out = line + "\n";
    if (::write(fd_, out.data(), out.size()) != static_cast<ssize_t>(out.size()) || ::fsync(fd_) != 0) {
        error = "cannot write the cash record";
        return false;
    }
    apply(line);
    return true;
}

// next S D N | sending S D N TARGET | free S D N | spent S D N | given S D N | took NULLIFIER N
void Record::apply(const std::string& line) {
    std::istringstream in(line);
    std::string what;
    in >> what;
    if (what == "took") {
        std::string nullifier;
        std::uint64_t n = 0;
        if (in >> nullifier >> n) taken[nullifier] = n;
        return;
    }
    Kind k;
    std::uint64_t n = 0;
    if (!(in >> k.first >> k.second >> n)) return;
    const auto id = std::make_pair(k, n);
    if (what == "next") {
        next[k] = std::max(next[k], n);
    } else if (what == "sending") {
        std::string target;
        in >> target;
        uses[id] = {State::Sending, target};
    } else if (what == "free") {
        uses.erase(id);
    } else if (what == "spent") {
        uses[id] = {State::Spent, ""};
    } else if (what == "given") {
        uses[id] = {State::Given, ""};
    }
}

// ---------------------------------------------------------------- the prover

std::string witnessText(bool redeem, Felt network, const SpendNote& value, const SpendNote& stamp, const Digest& out) {
    std::ostringstream o;
    o << (redeem ? 1 : 0) << ' ' << network << '\n';
    for (const SpendNote* n : {&value, &stamp}) {
        o << n->kind.second << ' ' << n->kind.first;
        for (auto v : n->secret.key) o << ' ' << v;
        for (auto v : n->secret.randomness) o << ' ' << v;
        o << ' ' << n->leaf;
        for (const auto& s : n->path)
            for (auto v : s) o << ' ' << v;
        o << '\n';
    }
    for (auto v : out) o << v << ' ';
    o << '\n';
    return o.str();
}

std::string defaultProver() {
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf);
    if (n <= 0 || n == static_cast<ssize_t>(sizeof buf)) return "primechain-cash-prover";
    const std::string self(buf, static_cast<std::size_t>(n));
    return self.substr(0, self.rfind('/') + 1) + "primechain-cash-prover";
}

bool blockNetwork() {
#if defined(__x86_64__)
    constexpr std::uint32_t arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr std::uint32_t arch = AUDIT_ARCH_AARCH64;
#else
    return false;
#endif
#if defined(__x86_64__) || defined(__aarch64__)
    static const std::uint32_t refused[] = {
        SYS_socket, SYS_socketpair, SYS_connect, SYS_bind, SYS_sendto, SYS_sendmsg, SYS_sendmmsg, SYS_ptrace,
        SYS_process_vm_readv, SYS_process_vm_writev, 425 /* io_uring_setup */, 438 /* pidfd_getfd */};
    std::vector<sock_filter> f;
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1));  // the x32 numbers
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    for (auto nr : refused) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    }
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog prog{static_cast<unsigned short>(f.size()), f.data()};
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
#endif
}

bool prove(const std::string& program, bool redeem, Felt network, const SpendNote& value, const SpendNote& stamp, const Digest& out,
           std::array<std::uint32_t, kCashPublicValues>& pv, Bytes& proof, std::string& error) {
    if (::access(program.c_str(), X_OK) != 0) { error = "the prover program is missing: " + program; return false; }
    const std::string witness = witnessText(redeem, network, value, stamp, out);
    int in[2], back[2];
    if (::pipe2(in, O_CLOEXEC) != 0) { error = "no pipe for the prover"; return false; }
    if (::pipe2(back, O_CLOEXEC) != 0) { ::close(in[0]); ::close(in[1]); error = "no pipe for the prover"; return false; }
    std::signal(SIGPIPE, SIG_IGN);  // a prover that dies early must not take the wallet with it
    const pid_t pid = ::fork();
    if (pid == 0) {
        if (::dup2(in[0], 0) < 0 || ::dup2(back[1], 1) < 0) ::_exit(126);
        for (int fd = 3; fd < 1024; ++fd) ::close(fd);  // the wallet's connection among them
        const rlimit none{0, 0};
        ::setrlimit(RLIMIT_CORE, &none);
        if (!blockNetwork()) ::_exit(125);
        char* const argv[] = {const_cast<char*>(program.c_str()), nullptr};
        char* const env[] = {nullptr};
        ::execve(program.c_str(), argv, env);
        ::_exit(127);
    }
    ::close(in[0]);
    ::close(back[1]);
    if (pid < 0) { ::close(in[1]); ::close(back[0]); error = "cannot start the prover"; return false; }
    // The witness (about 6 KB) fits in the pipe, so this never waits for the prover.
    std::size_t at = 0;
    while (at < witness.size()) {
        const ssize_t n = ::write(in[1], witness.data() + at, witness.size() - at);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
        at += static_cast<std::size_t>(n);
    }
    ::close(in[1]);
    Bytes got;
    std::uint8_t buf[65536];
    for (;;) {
        const ssize_t n = ::read(back[0], buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || got.size() > 2 * kMaxCashProofBytes) break;
        got.insert(got.end(), buf, buf + n);
    }
    ::close(back[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        error = WIFEXITED(status) && WEXITSTATUS(status) == 125 ? "this system cannot block the prover's network access; no proof made"
                                                                : "the prover failed";
        return false;
    }
    if (got.size() <= 4 * kCashPublicValues || got.size() > 4 * kCashPublicValues + kMaxCashProofBytes) { error = "the prover's answer has a wrong size"; return false; }
    for (std::size_t i = 0; i < kCashPublicValues; ++i) pv[i] = get32(got, 4 * i);
    proof.assign(got.begin() + 4 * kCashPublicValues, got.end());
    // What it proved must be what was asked.
    std::array<std::uint32_t, kCashPublicValues> want{};
    auto set = [&](std::size_t to, const Digest& d) { std::copy(d.begin(), d.end(), want.begin() + static_cast<std::ptrdiff_t>(to)); };
    set(0, cash::rootFromPath(commitmentOf(value.secret, value.kind, network), value.leaf, value.path));
    set(8, cash::rootFromPath(commitmentOf(stamp.secret, stamp.kind, network), stamp.leaf, stamp.path));
    set(16, nullifierOf(value.secret, value.kind, network));
    set(24, nullifierOf(stamp.secret, stamp.kind, network));
    set(32, out);
    want[40] = value.kind.second; want[41] = value.kind.first;
    want[42] = stamp.kind.second; want[43] = stamp.kind.first;
    want[44] = network; want[45] = redeem ? 1 : 0;
    if (pv != want) { error = "the prover proved something else than asked"; return false; }
    const auto r = primechain_next::stark::verifySpend(proof, pv);
    if (!r.accepted) { error = "the new proof does not verify: " + r.reason; return false; }
    return true;
}

}  // namespace primechain::next::cashwallet
