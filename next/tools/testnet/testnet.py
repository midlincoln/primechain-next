#!/usr/bin/env python3
"""A3.2 N5: the local testnet (docs/local-testnet.md).

Three validator processes, the fault relay between them (primechain-next-relay), a follower, two
reference miners (one direct, one through the follower) and the wallet, all on 127.0.0.1. Used by the
scenario tests (`scenarios.py`, CTest next_testnet_*) and the long run (`longrun.py`).

Port layout from a base B (all on 127.0.0.1; never 8339-8341 or 9339-9341):
  B+0..2   validator links          B+3..5  public ports        B+6..8  block-file ports
  B+9      the follower's public port
  B+10+3i+j  relay route: validator i dials validator j's link (frame route)
  B+20+3i+j  relay route: validator i fetches block files from validator j (stream route)
Every validator's `peer` and `block_peer` lines point at the relay; the follower, miners and wallet talk
to the validators directly (they stand outside the partitions, like the simulation's miner).

Processes are only ever stopped by the PIDs this module started.
"""
import os
import random
import signal
import socket
import subprocess
import sys
import time

N = 3
NAMES = ["v0", "v1", "v2"]

# Parameter IDs (next/include/primechain_next/parameters.hpp)
P_TIMEOUT_BASE = 10
P_TIMEOUT_CAP = 11
P_CHECKPOINT = 12   # K
P_WINDOW = 13       # W


def now():
    return time.time()


def stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Fail(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Fail("FAILED: " + what)


# ---------------------------------------------------------------- memory caps

def kind_of(name):
    return "validator" if name in NAMES else "miner" if name.startswith("miner") else name


def cap_for(memory_mb, name):
    """MB for a process: by its kind (validator, miner, relay, follower), else "default"."""
    return memory_mb.get(kind_of(name), memory_mb.get("default", 150))


class ScopeCap:
    """Each long-lived process in its own systemd --user scope (as the N2-N4 net tests do)."""

    def __init__(self, memory_mb):
        self.memory_mb = memory_mb
        os.environ.setdefault("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid())
        self.ok = os.environ.get("PCNEXT_NET_NO_SCOPE") is None and subprocess.call(
            ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=150M", "-p", "MemorySwapMax=0", "true"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
        print("each process runs in its own scope (MemoryMax per process, no swap)" if self.ok
              else "note: systemd-run --user unavailable; processes run without a memory cap", flush=True)

    def wrap(self, name, argv):
        if not self.ok:
            return argv, None
        mb = cap_for(self.memory_mb, name)
        return ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=%dM" % mb, "-p", "MemorySwapMax=0"] + argv, None


class CgroupCap:
    """The long run: everything is inside ONE delegated scope (MemoryMax, CPUQuota for the whole run);
    each process gets a child cgroup of that scope with its own memory.max. The caller (this Python
    process) moves itself into <scope>/supervisor first, so the scope can hand controllers down."""

    def __init__(self, memory_mb):
        self.memory_mb = memory_mb
        rel = open("/proc/self/cgroup").read().strip().split("::", 1)[1]
        self.root = "/sys/fs/cgroup" + rel
        sup = os.path.join(self.root, "supervisor")
        os.makedirs(sup, exist_ok=True)
        with open(os.path.join(sup, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
        with open(os.path.join(self.root, "cgroup.subtree_control"), "w") as f:
            f.write("+memory +cpu +pids")
        self.ok = True
        self.scope = os.path.basename(self.root)

    def group(self, name):
        path = os.path.join(self.root, name)
        if not os.path.isdir(path):
            os.makedirs(path)
            mb = cap_for(self.memory_mb, name)
            with open(os.path.join(path, "memory.max"), "w") as f:
                f.write("%dM" % mb)
            with open(os.path.join(path, "memory.swap.max"), "w") as f:
                f.write("0")
        return path

    def wrap(self, name, argv):
        procs = os.path.join(self.group(name), "cgroup.procs")

        def enter():
            with open(procs, "w") as f:
                f.write("0")
        return argv, enter


class NoCap:
    ok = False

    def wrap(self, name, argv):
        return argv, None


# ---------------------------------------------------------------- one process

class Proc:
    def __init__(self, name, argv, log, cap):
        self.name, self.argv, self.log, self.cap = name, argv, log, cap
        self.p = None

    def start(self):
        argv, pre = self.cap.wrap(self.name, self.argv)
        out = open(self.log, "ab")
        self.p = subprocess.Popen(argv, stdout=out, stderr=out, stdin=subprocess.DEVNULL, preexec_fn=pre)
        out.close()
        return self

    @property
    def pid(self):
        return self.p.pid if self.p else None

    def running(self):
        return self.p is not None and self.p.poll() is None

    def kill(self):  # SIGKILL by the PID we started
        if self.running():
            self.p.kill()
            self.p.wait(30)

    def term(self, timeout=30):  # SIGTERM by the PID we started, then SIGKILL
        if self.running():
            self.p.terminate()
            try:
                self.p.wait(timeout)
            except subprocess.TimeoutExpired:
                self.kill()

    def pause(self):
        if self.running():
            os.kill(self.p.pid, signal.SIGSTOP)

    def resume(self):
        if self.running():
            os.kill(self.p.pid, signal.SIGCONT)

    def usage(self):
        """(rss_kb, peak_kb, cpu_seconds) from /proc, or None."""
        if not self.running():
            return None
        try:
            rss = peak = 0
            for line in open("/proc/%d/status" % self.p.pid):
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    peak = int(line.split()[1])
            stat = open("/proc/%d/stat" % self.p.pid).read()
            fields = stat[stat.rindex(")") + 2:].split()
            cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
            return rss, peak, cpu
        except (OSError, ValueError, IndexError):
            return None


# ---------------------------------------------------------------- operator and relay sockets

def unix_command(path, line, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall((line + "\n").encode())
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks).decode(errors="replace")
    except OSError:
        return ""
    finally:
        s.close()


def parse_status(text):
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition(": ")
        if sep and k not in out:
            out[k] = v
    return out


# ---------------------------------------------------------------- the testnet

class Testnet:
    def __init__(self, root, bindir, base, network="test-n5", params=None, miner_period_ms=150,
                 validator_extra="", follower_extra="", cap=None, seed=1, log=print):
        self.root, self.bindir, self.base, self.network = root, bindir, base, network
        self.params = params or {}
        self.miner_period_ms = miner_period_ms
        self.validator_extra, self.follower_extra = validator_extra, follower_extra
        self.cap = cap or NoCap()
        self.seed = seed
        self.say = log
        self.validator_bin = os.path.join(bindir, "primechain-next-validator")
        self.miner_bin = os.path.join(bindir, "primechain-next-miner")
        self.wallet_bin = os.path.join(bindir, "primechain-next-wallet")
        self.relay_bin = os.path.join(bindir, "primechain-next-relay")
        for b in (self.validator_bin, self.miner_bin, self.wallet_bin, self.relay_bin):
            require(os.access(b, os.X_OK), "binary " + b)
        self.dirs = [os.path.join(root, n) for n in NAMES]
        self.ids = []
        self.procs = {}          # name -> Proc (validators v0..v2, relay, follower, miner-a, miner-b)
        self.tips = {}           # height -> tip, every tip any node ever reported (safety)
        self.violations = []
        self.paused = False

    # ports
    def link(self, i): return self.base + i
    def public(self, i): return self.base + 3 + i
    def blocks(self, i): return self.base + 6 + i
    def follower_port(self): return self.base + 9
    def route(self, i, j): return self.base + 10 + 3 * i + j
    def block_route(self, i, j): return self.base + 20 + 3 * i + j

    def log(self, name): return os.path.join(self.root, name + ".log")

    # ------------------------------------------------------------ setup

    def tool(self, argv, out, timeout=120):
        with open(out, "wb") as f:
            rc = subprocess.call(argv, stdout=f, stderr=subprocess.STDOUT, timeout=timeout)
        return rc, open(out, errors="replace").read()

    def setup(self):
        os.makedirs(self.root, exist_ok=True)
        for p in [self.base + k for k in range(29)]:
            require(not (8339 <= p <= 8341 or 9339 <= p <= 9341), "port %d is not ours" % p)
        for i, d in enumerate(self.dirs):
            rc, text = self.tool([self.validator_bin, "init", "--data-dir", d, "--network", self.network],
                                 os.path.join(self.root, "init-%d.txt" % i))
            require(rc == 0 and "key_id: " in text, "init validator %d: %s" % (i, text))
            self.ids.append(text.split("key_id: ")[1][:16])
        self.genesis = os.path.join(self.root, "genesis.txt")
        rc, text = self.tool([self.validator_bin, "genesis", "--network", self.network, "--out", self.genesis] +
                             [d + "/record.txt" for d in self.dirs], os.path.join(self.root, "genesis-out.txt"))
        require(rc == 0, "genesis: " + text)
        with open(self.genesis, "a") as f:
            for pid, v in sorted(self.params.items()):
                f.write("parameter %d %d\n" % (pid, v))
        for i in range(N):
            c = ["network = " + self.network, "data_dir = " + self.dirs[i], "genesis = " + self.genesis,
                 "listen = 127.0.0.1:%d" % self.link(i), "public_listen = 127.0.0.1:%d" % self.public(i),
                 "blocks_listen = 127.0.0.1:%d" % self.blocks(i)]
            for j in range(N):
                if j != i:
                    c.append("peer = 127.0.0.1:%d %s" % (self.route(i, j), self.ids[j]))
                    c.append("block_peer = 127.0.0.1:%d" % self.block_route(i, j))
            open(self.config(i), "w").write("\n".join(c) + "\n" + self.validator_extra)
        r = ["control = " + os.path.join(self.root, "relay.sock"), "seed = %d" % self.seed]
        for i in range(N):
            for j in range(N):
                if i != j:
                    r.append("route = %d 127.0.0.1:%d %s %s frame" % (self.route(i, j), self.link(j), NAMES[i], NAMES[j]))
                    r.append("route = %d 127.0.0.1:%d %s %s stream" % (self.block_route(i, j), self.blocks(j), NAMES[i], NAMES[j]))
        open(os.path.join(self.root, "relay.conf"), "w").write("\n".join(r) + "\n")
        self.follower_dir = os.path.join(self.root, "follower")
        os.makedirs(self.follower_dir, exist_ok=True)
        f = ["network = " + self.network, "data_dir = " + self.follower_dir, "genesis = " + self.genesis,
             "public_listen = 127.0.0.1:%d" % self.follower_port(), "upstream = 127.0.0.1:%d" % self.public(2)]
        f += ["block_peer = 127.0.0.1:%d" % self.blocks(j) for j in range(N)]
        open(os.path.join(self.root, "follower.conf"), "w").write("\n".join(f) + "\n" + self.follower_extra)
        # Alice is miner-a's key (it earns the rewards she sends); miner-b has its own; Bob receives.
        self.keys = {}
        for k in ("alice", "minerb", "bob"):
            path = os.path.join(self.root, k + ".key")
            rc, text = self.tool([self.wallet_bin, "keygen", "--key", path, "--plain"], os.path.join(self.root, k + "-keygen.txt"))
            require(rc == 0, "keygen " + k)
            self.keys[k] = path
        rc, text = self.tool([self.wallet_bin, "address", "--key", self.keys["bob"]], os.path.join(self.root, "bob-address.txt"))
        self.bob = text.strip()

    def config(self, i): return os.path.join(self.root, NAMES[i] + ".conf")

    # ------------------------------------------------------------ processes

    def start_relay(self):
        p = Proc("relay", [self.relay_bin, "--config", os.path.join(self.root, "relay.conf")], self.log("relay"), self.cap).start()
        self.procs["relay"] = p
        self.wait_socket(p, os.path.join(self.root, "relay.sock"), "stats")

    def wait_socket(self, p, path, command, timeout=60):
        until = now() + timeout
        while now() < until:
            if not p.running():
                raise Fail("%s exited at startup:\n%s" % (p.name, open(p.log, errors="replace").read()[-3000:]))
            if unix_command(path, command, 2):
                return
            time.sleep(0.05)
        raise Fail(p.name + " did not start")

    def start_validator(self, i):
        name = NAMES[i]
        p = Proc(name, [self.validator_bin, "run", "--config", self.config(i)], self.log(name), self.cap).start()
        self.procs[name] = p
        self.wait_socket(p, os.path.join(self.dirs[i], "control.sock"), "status")

    def start_follower(self):
        p = Proc("follower", [self.validator_bin, "follow", "--config", os.path.join(self.root, "follower.conf")],
                 self.log("follower"), self.cap).start()
        self.procs["follower"] = p
        self.wait_socket(p, os.path.join(self.follower_dir, "control.sock"), "status")

    def start_miners(self):
        period = str(self.miner_period_ms)
        a = [self.miner_bin, "mine", "--network", self.network, "--key", self.keys["alice"], "--bind", "127.0.0.2",
             "--period-ms", period] + sum([["--connect", "127.0.0.1:%d" % self.public(i)] for i in range(N)], [])
        b = [self.miner_bin, "mine", "--network", self.network, "--key", self.keys["minerb"], "--bind", "127.0.0.4",
             "--period-ms", period, "--connect", "127.0.0.1:%d" % self.follower_port()]
        self.procs["miner-a"] = Proc("miner-a", a, self.log("miner-a"), self.cap).start()
        self.procs["miner-b"] = Proc("miner-b", b, self.log("miner-b"), self.cap).start()

    def start_all(self):
        self.start_relay()
        for i in range(N):
            self.start_validator(i)
        self.start_follower()
        self.start_miners()

    def kill_validator(self, i):
        self.procs[NAMES[i]].kill()

    def stop_validator(self, i):
        name = NAMES[i]
        p = self.procs.get(name)
        if p and p.running():
            unix_command(os.path.join(self.dirs[i], "control.sock"), "stop")
            try:
                p.p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()

    def pause_miners(self):
        for m in ("miner-a", "miner-b"):
            if m in self.procs:
                self.procs[m].pause()
        self.paused = True

    def resume_miners(self):
        for m in ("miner-a", "miner-b"):
            if m in self.procs:
                self.procs[m].resume()
        self.paused = False

    def shutdown(self, clean=True):
        self.resume_miners()
        for m in ("miner-a", "miner-b"):
            if m in self.procs:
                self.procs[m].term(10)
        if clean:
            if "follower" in self.procs and self.procs["follower"].running():
                unix_command(os.path.join(self.follower_dir, "control.sock"), "stop")
                try:
                    self.procs["follower"].p.wait(30)
                except subprocess.TimeoutExpired:
                    pass
            for i in range(N):
                self.stop_validator(i)
        for p in self.procs.values():
            p.kill()

    # ------------------------------------------------------------ relay

    def relay(self, line):
        reply = unix_command(os.path.join(self.root, "relay.sock"), line)
        require(reply.startswith("ok") or line in ("stats", "status"), "relay: %s -> %s" % (line, reply.strip()))
        return reply

    # ------------------------------------------------------------ observation

    def status(self, name):
        if name == "follower":
            path = os.path.join(self.follower_dir, "control.sock")
        else:
            path = os.path.join(self.dirs[NAMES.index(name)], "control.sock")
        p = self.procs.get(name)
        if p is None or not p.running():
            return {}
        return parse_status(unix_command(path, "status"))

    def nodes(self):
        return NAMES + ["follower"]

    def observe(self):
        """Statuses of every running node; records every (height, tip) and fails on a second tip at one
        height (safety), or on a safety fault reported by a node."""
        seen = {}
        for name in self.nodes():
            s = self.status(name)
            if not s:
                continue
            seen[name] = s
            h, tip = int(s.get("height", "0")), s.get("tip", "")
            if h > 0 and tip:
                old = self.tips.setdefault(h, tip)
                if old != tip:
                    self.violations.append("%s height %d tip %s, another node %s" % (name, h, tip, old))
            if s.get("safety_fault", "none") != "none":
                self.violations.append("%s safety fault: %s" % (name, s.get("safety_fault")))
        require(not self.violations, "safety: " + "; ".join(self.violations))
        return seen

    def heights(self, names=None):
        seen = self.observe()
        return {n: int(seen[n].get("height", 0)) for n in (names or self.nodes()) if n in seen}

    def wait_heights(self, names, target, timeout):
        until = now() + timeout
        while now() < until:
            h = self.heights(names)
            if len(h) == len(names) and min(h.values()) >= target:
                return True
            for n in names:
                if n in self.procs and not self.procs[n].running():
                    raise Fail("%s died:\n%s" % (n, open(self.log(n), errors="replace").read()[-3000:]))
            time.sleep(0.2)
        return False

    def agreed(self, names):
        """One consistent snapshot: every node at one height with one tip and one header state root;
        validators also on one live state root (the open block's decided ranges) and in consensus."""
        seen = self.observe()
        if any(n not in seen for n in names):
            return None
        keys = {(seen[n].get("height"), seen[n].get("tip"), seen[n].get("tip_state_root")) for n in names}
        live = {seen[n].get("state_root") for n in names if n != "follower"}
        modes = {seen[n].get("mode") for n in names if n != "follower"}
        if len(keys) == 1 and len(live) == 1 and modes <= {"consensus"}:
            return int(seen[names[0]].get("height", 0))
        return None

    def wait_agree(self, names=None, timeout=120):
        """Pauses the miners (SIGSTOP, our PIDs) so the chain stands still, waits for every node to
        reach one tip and state, then lets the miners go on. Returns the height agreed at."""
        names = names or self.nodes()
        self.pause_miners()
        try:
            until = now() + timeout
            while now() < until:
                h = self.agreed(names)
                if h is not None:
                    return h
                time.sleep(0.2)
            seen = self.observe()
            raise Fail("no agreement within %d s: %s" % (timeout, {n: (seen.get(n, {}).get("height"), seen.get(n, {}).get("tip", "")[:12],
                                                                       seen.get(n, {}).get("mode")) for n in names}))
        finally:
            self.resume_miners()

    def transfer(self, amount=1000, via=None, wait_s=60):
        """Alice sends `amount` to Bob through a validator's public port (the first one up, or `via`)."""
        if via is None:
            via = next((i for i in range(N) if self.procs.get(NAMES[i]) and self.procs[NAMES[i]].running()), 0)
        out = os.path.join(self.root, "transfer-%d.txt" % int(now() * 1000))
        rc, text = self.tool([self.wallet_bin, "transfer", "--network", self.network, "--connect", "127.0.0.1:%d" % self.public(via),
                              "--bind", "127.0.0.3", "--key", self.keys["alice"], "--to", self.bob, "--amount", "%du" % amount,
                              "--fee", "1u", "--wait", str(wait_s), "--yes"], out, timeout=wait_s + 60)
        ok = rc == 0 and ": accepted" in text and "included by height" in text
        return ok, text

    def balance(self, address, i):
        out = os.path.join(self.root, "balance.txt")
        rc, text = self.tool([self.wallet_bin, "balance", "--network", self.network, "--connect", "127.0.0.1:%d" % self.public(i),
                              "--bind", "127.0.0.3", "--address", address], out, timeout=60)
        return rc, text

    def usage(self):
        return {name: p.usage() for name, p in self.procs.items()}

    def grep(self, name, text):
        try:
            return open(self.log(name), errors="replace").read().count(text)
        except OSError:
            return 0
