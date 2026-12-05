#!/usr/bin/env python3
"""A3.2 N5: the long run of the local testnet (docs/local-testnet.md).

usage:
  longrun.py run --out DIR --bindir DIR [--base PORT] [--hours H] [--period-ms MS] [--seed N]
                 [--fault-min M] [--fault-max M]   (minutes between faults, default 15 and 30)
                 [--faults kill,outage,stop,partition21,partition111,loss,follower,relay]   (default: all)
                 [--v1-status HOST:PORT]   (v1 status check, default 127.0.0.1:8339)
                 [--data DIR]   (the nodes' data, default /tmp/claude-UID/pcn5-<name of OUT>; OUT/net links to it)
  longrun.py summary --out DIR

`run` is meant to be started by run24.sh, inside ONE delegated systemd --user scope (MemoryMax,
CPUQuota for everything); each process gets a child cgroup with its own memory.max. It starts the
testnet (3 validators, the relay, a follower, two reference miners), sends a wallet transfer every ~10
minutes, injects a random fault every 15-30 minutes (kill/restart, a long outage that needs block-file
catch-up, a clean restart, a 2|1 or 1|1|1 partition, loss/delay/duplicates/reordering, a follower or
relay restart), heals it and checks that every node agrees again. Every minute it writes one CSV row
(heights, agreement, stall, RSS and CPU of every process, free memory, v1's status), events go to
events.log.

It stops by itself (only its own processes) when:
  - available memory (MemAvailable, `free -m` "available") < 400 MB,
  - v1's read-only status check (primechain-client status 127.0.0.1 8339) returns nothing twice in a row,
  - two tips at one height or a safety fault are seen (the evidence is kept),
  - the file DIR/STOP appears (stop.sh), or the hours are over.
"""
import csv
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testnet import (NAMES, P_CHECKPOINT, P_TIMEOUT_BASE, P_TIMEOUT_CAP, P_WINDOW, CgroupCap, Fail, Testnet,  # noqa: E402
                     stamp)

V1_CLIENT = "/home/primechain/primechain/build/primechain-client"
MIN_AVAILABLE_MB = 400
STALL_S = 300          # no new block for this long, with every validator up and no fault active: a stall
SAMPLE_S = 60
TICK_S = 10
PROCS = ["v0", "v1", "v2", "relay", "follower", "miner-a", "miner-b"]


def available_mb():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    return 0


V1_STATUS = ("127.0.0.1", "8339")  # --v1-status HOST:PORT (another v1 validator while the local one is paused)


def v1_ok():
    """Read-only: v1's own client asks a v1 validator's status (default 127.0.0.1:8339). Nothing else of v1
    is touched."""
    try:
        out = subprocess.run(["timeout", "30", V1_CLIENT, "status", V1_STATUS[0], V1_STATUS[1]], capture_output=True,
                             timeout=40).stdout
        return bool(out.strip())
    except (OSError, subprocess.TimeoutExpired):
        return False


def du_mb(path):
    total = 0
    for d, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(d, f))
            except OSError:
                pass
    return total / 1048576


class Run:
    def __init__(self, args):
        self.out = args["out"]
        self.hours = float(args.get("hours", 24))
        self.kinds = args["faults"].split(",") if args.get("faults") else None
        self.fault_s = (60 * float(args.get("fault_min", 15)), 60 * float(args.get("fault_max", 30)))
        self.rng = random.Random(int(args.get("seed", int(time.time()))))
        os.makedirs(self.out, exist_ok=True)
        self.events = open(os.path.join(self.out, "events.log"), "a", buffering=1)
        self.cap = CgroupCap({"validator": 150, "follower": 100, "relay": 60, "miner": 60, "default": 100})
        open(os.path.join(self.out, "cgroup"), "w").write(self.cap.root + "\n")
        open(os.path.join(self.out, "runner.pid"), "w").write(str(os.getpid()) + "\n")
        period = int(args.get("period_ms", 4000))
        # The data directories live under a short path (a Unix socket path holds at most 107 bytes);
        # OUT/net links to them.
        data = args.get("data") or "/tmp/claude-%d/pcn5-%s" % (os.getuid(), os.path.basename(os.path.normpath(self.out)))
        os.makedirs(data, exist_ok=True)
        link = os.path.join(self.out, "net")
        if not os.path.lexists(link):
            os.symlink(data, link)
        self.net = Testnet(data, args["bindir"], int(args.get("base", 20200)), network="test-n5-long",
                           params={P_TIMEOUT_BASE: 2000, P_TIMEOUT_CAP: 30000, P_CHECKPOINT: 100, P_WINDOW: 50},
                           miner_period_ms=period, validator_extra="catchup_poll_ms = 2000\n",
                           follower_extra="catchup_poll_ms = 2000\n", cap=self.cap, seed=self.rng.randrange(1 << 30),
                           log=self.event)
        self.csv_path = os.path.join(self.out, "samples.csv")
        new = not os.path.exists(self.csv_path)
        self.csv_file = open(self.csv_path, "a", newline="", buffering=1)
        self.csv = csv.writer(self.csv_file)
        if new:
            cols = ["utc", "elapsed_s", "phase", "scenario"] + ["h_" + n for n in NAMES + ["follower"]] + [
                "max_h", "blocks_last_min", "same_tip", "conflicts", "stall", "avail_mb", "v1_ok", "scope_mb"]
            for p in PROCS:
                cols += ["rss_mb_" + p, "cpu_pct_" + p]
            cols += ["transfers_ok", "transfers_failed", "unexpected_exits", "scenarios", "heals_ok", "heals_failed", "disk_mb"]
            self.csv.writerow(cols)
        self.scenario = None         # dict while a fault is active
        self.phase = "start"
        self.next_fault = 0.0
        self.next_transfer = 0.0
        self.transfer = None         # (Popen, started, out path)
        self.counts = {"transfers_ok": 0, "transfers_failed": 0, "unexpected_exits": 0, "scenarios": 0, "heals_ok": 0,
                       "heals_failed": 0, "stalls": 0}
        self.cpu_prev = {}
        self.last_h = 0
        self.last_progress = time.time()
        self.last_sample_h = 0
        self.stalled = False
        self.verify_since = None
        self.v1_failures = 0

    def event(self, text):
        self.events.write("%s %s\n" % (stamp(), text))

    # ------------------------------------------------------------ faults

    def inject(self):
        net, r = self.net, self.rng
        kinds = ["kill", "kill", "outage", "stop", "partition21", "partition21", "partition111", "loss", "loss",
                 "follower", "relay"]
        kind = r.choice(self.kinds or kinds)
        s = {"kind": kind, "start": time.time()}
        if kind in ("kill", "outage", "stop"):
            i = r.randrange(3)
            s["victim"] = i
            s["duration"] = {"kill": r.uniform(20, 90), "outage": r.uniform(240, 480), "stop": r.uniform(30, 60)}[kind]
            if kind == "stop":
                net.stop_validator(i)
            else:
                net.kill_validator(i)
            s["text"] = "%s %s for %.0f s" % ({"kill": "SIGKILL", "outage": "SIGKILL (long outage)", "stop": "clean stop"}[kind],
                                               NAMES[i], s["duration"])
        elif kind == "partition21":
            i = r.randrange(3)
            mode = r.choice(["cut", "blackhole"])
            groups = ",".join(NAMES[j] for j in range(3) if j != i) + "|" + NAMES[i]
            s["duration"] = r.uniform(120, 300)
            net.relay("partition %s %s" % (groups, mode))
            s["text"] = "partition %s (%s) for %.0f s" % (groups, mode, s["duration"])
        elif kind == "partition111":
            s["duration"] = r.uniform(60, 180)
            net.relay("partition v0|v1|v2 cut")
            s["text"] = "partition v0|v1|v2 for %.0f s" % s["duration"]
        elif kind == "loss":
            s["duration"] = r.uniform(180, 360)
            rule = "drop=%.2f delay=%d jitter=%d dup=0.05 reorder=0.05" % (r.uniform(0.1, 0.3), r.randrange(20, 200), r.randrange(0, 100))
            net.relay("set * * " + rule)
            s["text"] = "loss on every link (%s) for %.0f s" % (rule, s["duration"])
        elif kind == "follower":
            s["duration"] = r.uniform(20, 60)
            net.procs["follower"].kill()
            s["text"] = "SIGKILL the follower for %.0f s" % s["duration"]
        elif kind == "relay":
            s["duration"] = r.uniform(5, 20)
            net.procs["relay"].kill()
            s["text"] = "SIGKILL the relay (every link drops) for %.0f s" % s["duration"]
        self.scenario = s
        self.phase = "fault"
        self.counts["scenarios"] += 1
        self.event("FAULT [%s] %s" % (kind, s["text"]))

    def heal(self):
        net, s = self.net, self.scenario
        kind = s["kind"]
        if kind in ("kill", "outage", "stop"):
            net.start_validator(s["victim"])
        elif kind in ("partition21", "partition111"):
            net.relay("heal")
        elif kind == "loss":
            net.relay("clear")
        elif kind == "follower":
            net.start_follower()
        elif kind == "relay":
            net.start_relay()
        self.event("HEAL %s" % s["text"])
        self.phase = "verify"
        self.verify_since = time.time()

    def verify(self):
        """After a heal: every node on one tip and state. Opportunistic first (the miners keep going);
        after 2 minutes the miners are paused (SIGSTOP) for an exact check, up to 3 more minutes."""
        net = self.net
        h = net.agreed(net.nodes())
        waited = time.time() - self.verify_since
        if h is None and waited > 120:
            try:
                h = net.wait_agree(timeout=180)
            except Fail as e:
                self.counts["heals_failed"] += 1
                self.event("NOT AGREED after %s: %s" % (self.scenario["text"], e))
                self.end_fault()
                return
        if h is not None:
            self.counts["heals_ok"] += 1
            extra = ""
            s = self.scenario
            if s["kind"] in ("kill", "outage", "stop"):
                st = net.status(NAMES[s["victim"]])
                extra = " (%s catchups=%s joins=%s)" % (NAMES[s["victim"]], st.get("catchups"), st.get("joins"))
            self.event("AGREED at height %d, %.0f s after the heal of: %s%s" % (h, waited, s["text"], extra))
            self.end_fault()

    def end_fault(self):
        self.scenario = None
        self.phase = "healthy"
        self.next_fault = time.time() + self.rng.uniform(*self.fault_s)

    # ------------------------------------------------------------ transfers

    def transfer_tick(self):
        net = self.net
        if self.transfer:
            p, started, out = self.transfer
            if p.poll() is None:
                if time.time() - started > 300:
                    p.kill()
                    p.wait()
                else:
                    return
            text = open(out, errors="replace").read()
            ok = p.returncode == 0 and ": accepted" in text and "included by height" in text
            self.counts["transfers_ok" if ok else "transfers_failed"] += 1
            self.event("TRANSFER %s: %s" % ("ok" if ok else "failed", " | ".join(text.strip().splitlines()[-2:])))
            self.transfer = None
            self.next_transfer = time.time() + self.rng.uniform(8 * 60, 12 * 60)
            return
        if time.time() < self.next_transfer or self.phase != "healthy":
            return
        up = [i for i in range(3) if net.procs[NAMES[i]].running()]
        if not up:
            return
        via = self.rng.choice(up)
        out = os.path.join(net.root, "transfer-last.txt")
        f = open(out, "wb")
        args = [net.wallet_bin, "transfer", "--network", net.network, "--connect", "127.0.0.1:%d" % net.public(via),
                "--bind", "127.0.0.3", "--key", net.keys["alice"], "--to", net.bob, "--amount", "1000u", "--fee", "1u",
                "--wait", "180", "--yes"]
        self.transfers_sent = getattr(self, "transfers_sent", 0) + 1
        if self.transfers_sent % 2 == 0:  # T1-0: every other transfer carries a memo
            args += ["--memo", "long run transfer %d" % self.transfers_sent]
        p = subprocess.Popen(args, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        f.close()
        self.transfer = (p, time.time(), out)

    # ------------------------------------------------------------ supervision

    def expected_down(self):
        s = self.scenario
        if not s:
            return set()
        if s["kind"] in ("kill", "outage", "stop"):
            return {NAMES[s["victim"]]}
        return {s["kind"]} & {"follower", "relay"}

    def supervise(self):
        """A process that exited without being told to is logged (with its last lines) and restarted."""
        net = self.net
        for name in PROCS:
            p = net.procs.get(name)
            if p is None or p.running() or name in self.expected_down():
                continue
            self.counts["unexpected_exits"] += 1
            tail = ""
            try:
                tail = " | ".join(open(p.log, errors="replace").read().strip().splitlines()[-5:])
            except OSError:
                pass
            self.event("UNEXPECTED EXIT %s rc=%s: %s" % (name, p.p.returncode if p.p else "?", tail))
            if name in NAMES:
                net.start_validator(NAMES.index(name))
            elif name == "follower":
                net.start_follower()
            elif name == "relay":
                net.start_relay()
            else:
                p.start()

    def sample(self, elapsed):
        net = self.net
        seen = net.observe()
        hs = {n: int(seen[n].get("height", 0)) if n in seen else None for n in net.nodes()}
        vals = [h for h in hs.values() if h is not None]
        max_h = max(vals) if vals else 0
        same_tip = ""
        if all(hs[n] is not None for n in net.nodes()) and len(set(vals)) == 1:
            same_tip = int(len({seen[n].get("tip") for n in net.nodes()}) == 1)
        row = [stamp(), int(elapsed), self.phase, self.scenario["text"] if self.scenario else ""]
        row += ["" if hs[n] is None else hs[n] for n in net.nodes()]
        row += [max_h, max_h - self.last_sample_h, same_tip, len(net.violations), int(self.stalled), available_mb(),
                int(self.v1_last), self.scope_mb()]
        t = time.time()
        for name in PROCS:
            p = net.procs.get(name)
            u = p.usage() if p else None
            if not u:
                row += ["", ""]
                continue
            rss, _, cpu = u
            prev = self.cpu_prev.get(name)
            pct = ""
            if prev and prev[0] == p.pid:
                pct = round(100 * (cpu - prev[1]) / max(1e-6, t - prev[2]), 2)
            self.cpu_prev[name] = (p.pid, cpu, t)
            row += [round(rss / 1024, 1), pct]
        row += [self.counts[k] for k in ("transfers_ok", "transfers_failed", "unexpected_exits", "scenarios", "heals_ok",
                                         "heals_failed")]
        row += [round(du_mb(net.root), 1)]
        self.csv.writerow(row)
        self.last_sample_h = max_h

    def scope_mb(self):
        try:
            return round(int(open(os.path.join(self.cap.root, "memory.current")).read()) / 1048576, 1)
        except OSError:
            return ""

    def progress_tick(self):
        h = self.net.heights()
        top = max(h.values()) if h else 0
        if top > self.last_h:
            self.last_h = top
            self.last_progress = time.time()
            if self.stalled:
                self.event("STALL ENDED at height %d" % top)
            self.stalled = False
            return
        all_up = all(self.net.procs[n].running() for n in NAMES)
        quiet = self.scenario is None or self.scenario["kind"] in ("follower", "loss")
        if all_up and quiet and not self.stalled and time.time() - self.last_progress > STALL_S:
            self.stalled = True
            self.counts["stalls"] += 1
            self.event("STALL: no new block for %d s with every validator up and no partition (height %d)" % (STALL_S, top))

    # ------------------------------------------------------------ main loop

    def stop_reason(self):
        if os.path.exists(os.path.join(self.out, "STOP")):
            return "STOP file (stop.sh)"
        a = available_mb()
        if a < MIN_AVAILABLE_MB:
            return "SAFETY STOP: available memory %d MB < %d MB" % (a, MIN_AVAILABLE_MB)
        return None

    def run(self):
        net = self.net
        t0 = time.time()
        self.event("START out=%s hours=%.1f pid=%d cgroup=%s miner_period_ms=%d" % (self.out, self.hours, os.getpid(), self.cap.root,
                                                                                  net.miner_period_ms))
        reason = None
        try:
            net.setup()
            net.start_all()
            self.event("testnet up: ports %d-%d, data %s" % (net.base, net.base + 28, net.root))
            self.phase = "healthy"
            self.next_fault = time.time() + self.rng.uniform(*self.fault_s)
            self.next_transfer = time.time() + 5 * 60
            self.v1_last = v1_ok()
            next_sample = time.time()
            end = t0 + self.hours * 3600
            while True:
                reason = self.stop_reason()
                if reason:
                    break
                if time.time() >= end:
                    reason = "done: %.1f hours" % self.hours
                    break
                try:
                    self.supervise()
                    self.progress_tick()
                    if self.phase == "healthy" and time.time() >= self.next_fault:
                        self.inject()
                    elif self.phase == "fault" and time.time() - self.scenario["start"] >= self.scenario["duration"]:
                        self.heal()
                    elif self.phase == "verify":
                        self.verify()
                    self.transfer_tick()
                    if time.time() >= next_sample:
                        self.v1_last = v1_ok()
                        if not self.v1_last:
                            time.sleep(10)
                            self.v1_last = v1_ok()
                        if not self.v1_last:
                            reason = "SAFETY STOP: v1's status check (%s:%s) returned nothing twice" % V1_STATUS
                            self.sample(time.time() - t0)
                            break
                        self.sample(time.time() - t0)
                        next_sample += SAMPLE_S
                        if next_sample < time.time():  # after a long blocking check: no burst of rows
                            next_sample = time.time() + SAMPLE_S
                except Fail as e:
                    if net.violations:
                        reason = "SAFETY STOP: disagreement: %s" % e
                        break
                    self.event("ERROR %s" % e)
                time.sleep(TICK_S)
        except Exception as e:  # noqa: BLE001
            reason = "ERROR: %r" % e
        finally:
            self.event("STOPPING: %s" % reason)
            try:
                self.sample(time.time() - t0)
            except Exception:  # noqa: BLE001
                pass
            try:
                if self.transfer:
                    self.transfer[0].kill()
                net.shutdown(clean=not (reason or "").startswith("SAFETY STOP: available"))
            finally:
                for p in net.procs.values():
                    p.kill()
            self.event("STOPPED: %s" % reason)
            open(os.path.join(self.out, "stopped"), "w").write("%s %s\n" % (stamp(), reason))
            summary(self.out, write=True)


# ---------------------------------------------------------------- summary

def summary(out, write=False):
    rows = list(csv.DictReader(open(os.path.join(out, "samples.csv"))))
    events = open(os.path.join(out, "events.log")).read().splitlines() if os.path.exists(os.path.join(out, "events.log")) else []
    lines = []
    if not rows:
        lines.append("no samples yet")
    else:
        first, last = rows[0], rows[-1]
        hours = int(last["elapsed_s"]) / 3600
        h0, h1 = int(first["max_h"] or 0), int(last["max_h"] or 0)
        lines.append("run: %s .. %s (%.2f h, %d samples)" % (first["utc"], last["utc"], hours, len(rows)))
        lines.append("height: %d -> %d (%d blocks, %.0f per hour)" % (h0, h1, h1 - h0, (h1 - h0) / hours if hours > 0 else 0))
        lines.append("disagreements (two tips at one height, or a safety fault): %s" % last["conflicts"])
        lines.append("stalls (no block for %d s, all validators up, no partition): %d" %
                     (STALL_S, sum(1 for e in events if " STALL: " in e)))
        for k in ("scenarios", "heals_ok", "heals_failed", "transfers_ok", "transfers_failed", "unexpected_exits"):
            lines.append("%s: %s" % (k, last[k]))
        same = [r["same_tip"] for r in rows if r["same_tip"] != ""]
        lines.append("samples with all five nodes at one height: %d, all on one tip: %d" % (len(same), sum(1 for s in same if s == "1")))
        kinds = {}
        for e in events:
            if " FAULT [" in e:
                k = e.split(" FAULT [", 1)[1].split("]")[0]
                kinds[k] = kinds.get(k, 0) + 1
        if kinds:
            lines.append("faults: " + ", ".join("%s x%d" % (k, v) for k, v in sorted(kinds.items())))
        heal_times = [float(e.split(", ")[1].split(" s after")[0]) for e in events if " AGREED at height " in e]
        if heal_times:
            heal_times.sort()
            lines.append("agreement after a heal: median %.0f s, max %.0f s" % (heal_times[len(heal_times) // 2], heal_times[-1]))
        lines.append("memory and CPU per process (RSS MB: mean / max; CPU %: mean / max):")
        for p in PROCS:
            rss = [float(r["rss_mb_" + p]) for r in rows if r.get("rss_mb_" + p)]
            cpu = [float(r["cpu_pct_" + p]) for r in rows if r.get("cpu_pct_" + p)]
            if rss:
                lines.append("  %-9s RSS %.1f / %.1f   CPU %.2f / %.2f" % (p, sum(rss) / len(rss), max(rss),
                                                                       sum(cpu) / len(cpu) if cpu else 0, max(cpu) if cpu else 0))
        scope = [float(r["scope_mb"]) for r in rows if r.get("scope_mb")]
        avail = [int(r["avail_mb"]) for r in rows if r.get("avail_mb")]
        if scope:
            lines.append("whole scope memory (MB): mean %.0f, max %.0f; host available memory min %d MB" %
                         (sum(scope) / len(scope), max(scope), min(avail) if avail else 0))
        lines.append("v1 status failures in samples: %d" % sum(1 for r in rows if r["v1_ok"] == "0"))
        lines.append("data on disk: %s MB" % last["disk_mb"])
    stopped = os.path.join(out, "stopped")
    lines.append("state: " + (("stopped " + open(stopped).read().strip()) if os.path.exists(stopped) else "running"))
    notable = [e for e in events if any(w in e for w in ("STALL", "NOT AGREED", "UNEXPECTED", "SAFETY", "ERROR", "TRANSFER failed"))]
    if notable:
        lines.append("notable events (last 10):")
        lines += ["  " + e for e in notable[-10:]]
    text = "\n".join(lines) + "\n"
    if write:
        open(os.path.join(out, "summary.txt"), "w").write(text)
    return text


def parse(argv):
    a = {}
    i = 0
    while i < len(argv):
        if argv[i].startswith("--") and i + 1 < len(argv):
            a[argv[i][2:].replace("-", "_")] = argv[i + 1]
            i += 2
        else:
            raise SystemExit(__doc__)
    return a


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("run", "summary"):
        print(__doc__)
        return 64
    a = parse(sys.argv[2:])
    global V1_STATUS
    if "v1_status" in a:
        host, _, port = a.pop("v1_status").rpartition(":")
        V1_STATUS = (host, port)
    if "out" not in a:
        print(__doc__)
        return 64
    if sys.argv[1] == "summary":
        sys.stdout.write(summary(a["out"]))
        return 0
    Run(a).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
