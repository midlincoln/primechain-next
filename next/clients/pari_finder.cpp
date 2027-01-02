#include "pari_finder.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <memory>
#include <stdexcept>

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace primechain::next::clients {
namespace {

// One line of input per curve, one line of output: find.py's item line, or "none" when no point of the
// curve pins its order down (the next curve is then tried). As in find.py and the checker.
constexpr const char* kProgram =
    "item(i,q,a,b)={my(E=ellinit([a,b],q),N,f,t,w=sqrtint(4*q),P,o);"
    "if(#E==0,print(\"none\");return);N=ellcard(E);f=factor(N);t=q+1-N;"
    "for(k=1,64,P=random(E);if(#P<2,next);o=ellorder(E,P,[N,f]);"
    "if((q+1+w)\\o-(q-w)\\o==1,"
    "print1(\"item \",i,\" t \",t,\" x \",lift(P[1]),\" y \",lift(P[2]),\" N\");"
    "for(j=1,#f~,print1(\" \",f[j,1],\"^\",f[j,2]));print();return));print(\"none\")};\n";

class Gp {
public:
    Gp(const std::string& program, const std::atomic<bool>* stop) : stop_(stop) {
        int in[2], out[2];
        if (::pipe2(in, O_CLOEXEC) != 0) throw std::runtime_error("no pipe for PARI");
        if (::pipe2(out, O_CLOEXEC) != 0) { ::close(in[0]); ::close(in[1]); throw std::runtime_error("no pipe for PARI"); }
        posix_spawn_file_actions_t files;
        posix_spawn_file_actions_init(&files);
        posix_spawn_file_actions_adddup2(&files, in[0], 0);
        posix_spawn_file_actions_adddup2(&files, out[1], 1);
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        posix_spawnattr_setpgroup(&attr, 0);  // Ctrl-C reaches the miner, which ends gp itself
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
        std::string name = program, q = "-q", f = "-f", s = "-s", size = "64M";
        char* argv[] = {name.data(), q.data(), f.data(), s.data(), size.data(), nullptr};
        const int rc = ::posix_spawnp(&pid_, name.c_str(), &files, &attr, argv, environ);
        posix_spawn_file_actions_destroy(&files);
        posix_spawnattr_destroy(&attr);
        ::close(in[0]);
        ::close(out[1]);
        in_ = in[1];
        out_ = out[0];
        if (rc != 0) {
            pid_ = -1;
            ::close(in_);
            ::close(out_);
            throw std::runtime_error("curve work above " + std::to_string(curvework::kSmallFinderBits) + " bits needs PARI, and '" + program +
                                     "' does not start (" + std::strerror(rc) + "): install it with: sudo apt install pari-gp pari-seadata");
        }
        write(kProgram);
    }
    ~Gp() {
        if (pid_ <= 0) return;
        ::kill(pid_, SIGKILL);
        int status = 0;
        while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
        ::close(in_);
        ::close(out_);
    }
    Gp(const Gp&) = delete;
    Gp& operator=(const Gp&) = delete;

    std::optional<curvework::Item> item(std::uint64_t index, const Integer& q, const Integer& a, const Integer& b) {
        write("item(" + std::to_string(index) + "," + q.get_str() + "," + a.get_str() + "," + b.get_str() + ")\n");
        std::string line;
        if (!readLine(line) || line == "none") return std::nullopt;
        std::vector<curvework::Item> items;
        std::string error;
        if (!curvework::parseFinderOutput(line + "\n", items, error) || items.size() != 1 || items[0].index != index)
            throw std::runtime_error("PARI answered: " + line.substr(0, 200));
        return items[0];
    }

    std::string ask(const std::string& command) {
        write(command + "\n");
        std::string line;
        readLine(line);
        return line;
    }

private:
    void write(const std::string& text) {  // a few hundred bytes: a pipe takes them at once
        for (std::size_t at = 0; at < text.size();) {
            const ssize_t n = ::write(in_, text.data() + at, text.size() - at);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) throw std::runtime_error("PARI's gp ended by itself");
            at += static_cast<std::size_t>(n);
        }
    }
    bool readLine(std::string& line) {  // false when told to stop
        for (;;) {
            const auto end = buffer_.find('\n');
            if (end != std::string::npos) {
                line = buffer_.substr(0, end);
                buffer_.erase(0, end + 1);
                return true;
            }
            if (stop_ && stop_->load()) return false;
            pollfd p{out_, POLLIN, 0};
            if (::poll(&p, 1, 10) <= 0) continue;
            char part[4096];
            const ssize_t n = ::read(out_, part, sizeof part);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) throw std::runtime_error("PARI's gp ended by itself");
            buffer_.append(part, static_cast<std::size_t>(n));
        }
    }

    const std::atomic<bool>* stop_;
    pid_t pid_ = -1;
    int in_ = -1, out_ = -1;
    std::string buffer_;
};

}  // namespace

bool pariHasTables(const std::string& program) {
    try {
        Gp gp(program, nullptr);
        return gp.ask("print(#externstr(Str(\"ls '\",default(datadir),\"/seadata' 2>/dev/null\")))") != "0";
    } catch (const std::exception&) {
        return true;
    }
}

mining::CurveFinder pariCurveFinder(unsigned cores, const std::atomic<bool>* stop, const std::string& program) {
    return [=](const curvework::Seed&, const curvework::Seed& curve_seed, const Integer& q, unsigned, std::uint32_t count,
               std::vector<curvework::Item>& out, std::string& error) {
        return curvework::findItems(
            [&]() -> curvework::CurveSolver {
                auto gp = std::make_shared<Gp>(program, stop);
                return [gp, &curve_seed, &q](std::uint64_t index) {
                    Integer a, b;
                    curvework::curveCoefficients(curve_seed, index, q, a, b);
                    return gp->item(index, q, a, b);
                };
            },
            count, out, error, cores, stop);
    };
}

}  // namespace primechain::next::clients
