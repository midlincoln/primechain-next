#!/usr/bin/env python3
"""A3.2 N5: the consensus simulation's scenarios against real processes (CTest next_testnet_*).

usage: scenarios.py MODE BINDIR BASE_PORT
  crash      SIGKILL each validator in turn, the other two go on, it restarts and rejoins; a transfer
  catchup    a validator down while the others go far past the decision window (W = 20); on restart it
             catches up by block files (N4) and joins
  partition  2|1 isolating each validator (cut and blackhole), the isolated one killed and restarted
             while cut off; 1|1|1 decides nothing; every split heals
  loss       20% frame loss, delay and jitter, duplicates and reordering on every link; progress, a
             transfer, then agreement once it clears
Each mode runs its own testnet (3 validators, the relay, a follower, two reference miners) and checks
after every step that all nodes (the follower too) agree on the tip and state root and that the chain
moved on. Every tip ever seen is recorded: two tips at one height fail at once (safety).
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testnet import (NAMES, P_CHECKPOINT, P_WINDOW, Fail, ScopeCap, Testnet, require)  # noqa: E402

checks = 0


def check(cond, what):
    global checks
    checks += 1
    require(cond, what)


def say(*a):
    print(*a, flush=True)


def top(net, names):
    h = net.heights(names)
    return max(h.values()) if h else 0


def others(i):
    return [NAMES[j] for j in range(3) if j != i]


def crash(net):
    net.start_all()
    check(net.wait_heights(NAMES, 5, 180), "the testnet decides blocks (height 5)")
    h = net.wait_agree()
    say("  started; all five nodes agree at height %d" % h)
    for i in range(3):
        before = top(net, NAMES)
        net.kill_validator(i)
        check(net.wait_heights(others(i) + ["follower"], before + 3, 120), "two validators go on while %s is down" % NAMES[i])
        net.start_validator(i)
        check(net.grep(NAMES[i], " restored") >= 1, NAMES[i] + " restored its saved state")
        check(net.wait_heights(NAMES, before + 5, 120), NAMES[i] + " rejoins and decides again")
        h = net.wait_agree()
        check(h >= before + 5, "progress")
        say("  %s killed at height %d, restarted; all agree at %d" % (NAMES[i], before, h))
    ok, text = net.transfer(1000)
    check(ok, "Alice's transfer to Bob is accepted and included:\n" + text)
    net.wait_agree()  # the wallet saw the block at one validator; the others may be a moment behind
    for i in range(3):
        rc, text = net.balance(net.bob, i)
        check(rc == 0 and " 1000" in text, "%s shows Bob's 1000:\n%s" % (NAMES[i], text))
    net.wait_agree()
    say("  a transfer of 1000 was included; every validator shows it")


def catchup(net):
    net.start_all()
    check(net.wait_heights(NAMES, 5, 180), "the testnet decides blocks (height 5)")
    net.wait_agree()
    before = top(net, NAMES)
    net.kill_validator(2)
    check(net.wait_heights(["v0", "v1", "follower"], before + 30, 300), "v0 and v1 go 30 blocks on, past the window W = 20")
    net.start_validator(2)
    until = time.time() + 300
    while time.time() < until and net.grep("v2", "catch-up: joined consensus") == 0:
        net.observe()
        time.sleep(0.5)
    check(net.grep("v2", "catch-up: joined consensus") >= 1, "v2 caught up by block files and joined consensus")
    s = net.status("v2")
    check(int(s.get("catchups", "0")) >= 1 and int(s.get("joins", "0")) >= 1, "v2's status counts the catch-up and the join")
    h = net.wait_agree()
    after = top(net, NAMES)
    check(net.wait_heights(NAMES, after + 3, 120), "all three decide again after the catch-up")
    say("  v2 was down from height %d to %d+; caught up by block files, all agree at %d, then went on" % (before, before + 30, h))


def partition(net):
    net.start_all()
    check(net.wait_heights(NAMES, 5, 180), "the testnet decides blocks (height 5)")
    net.wait_agree()
    for i, mode in ((0, "cut"), (1, "blackhole"), (2, "cut")):
        groups = ",".join(others(i)) + "|" + NAMES[i]
        net.relay("partition %s %s" % (groups, mode))
        time.sleep(1.0)
        hx = net.heights([NAMES[i]])[NAMES[i]]
        start = top(net, others(i))
        check(net.wait_heights(others(i), start + 4, 150), "the majority %s goes on (%s)" % (groups, mode))
        if i == 2:  # as in the simulation: the isolated node crashes and restarts while cut off
            net.kill_validator(2)
            net.start_validator(2)
            check(net.wait_heights(others(i), start + 6, 150), "the majority goes on while v2 restarts")
        check(net.heights([NAMES[i]])[NAMES[i]] <= hx + 1, "the isolated %s does not advance alone" % NAMES[i])
        net.relay("heal")
        h = net.wait_agree(timeout=180)
        check(h >= start + 4, "progress across the split")
        say("  %s (%s): majority went from %d on, isolated stayed at %d; healed, all agree at %d" % (groups, mode, start, hx, h))
    net.relay("partition v0|v1|v2 cut")
    time.sleep(2.0)
    frozen = net.heights(NAMES)
    time.sleep(15.0)
    check(net.heights(NAMES) == frozen, "1|1|1 decides nothing: %s -> %s" % (frozen, net.heights(NAMES)))
    net.relay("heal")
    h0 = top(net, NAMES)
    check(net.wait_heights(NAMES, h0 + 3, 180), "progress after healing 1|1|1")
    h = net.wait_agree(timeout=180)
    say("  1|1|1: frozen at %s for 15 s; healed, all agree at %d" % (frozen, h))


def loss(net):
    net.start_all()
    check(net.wait_heights(NAMES, 5, 180), "the testnet decides blocks (height 5)")
    net.wait_agree()
    net.relay("set * * drop=0.2 delay=30 jitter=60 dup=0.05 reorder=0.05")
    start = top(net, NAMES)
    t0 = time.time()
    check(net.wait_heights(NAMES + ["follower"], start + 20, 300), "progress under 20% loss, delay, duplicates and reordering")
    took = time.time() - t0
    ok, text = net.transfer(1000, wait_s=120)
    check(ok, "a transfer is included under loss:\n" + text)
    stats = net.relay("stats")
    dropped = sum(int(w.split("=")[1]) for line in stats.splitlines() if line.startswith("route:")
                  for w in line.split() if w.startswith("dropped="))
    dup = sum(int(w.split("=")[1]) for line in stats.splitlines() if line.startswith("route:")
              for w in line.split() if w.startswith("duplicated="))
    reo = sum(int(w.split("=")[1]) for line in stats.splitlines() if line.startswith("route:")
              for w in line.split() if w.startswith("reordered="))
    check(dropped > 0 and dup > 0 and reo > 0, "the relay dropped, duplicated and reordered frames")
    net.relay("clear")
    h = net.wait_agree(timeout=180)
    say("  20 blocks in %.0f s under loss (relay: %d frames dropped, %d duplicated, %d reordered); a transfer included;"
        " cleared, all agree at %d" % (took, dropped, dup, reo, h))


MODES = {"crash": (crash, {}), "catchup": (catchup, {P_CHECKPOINT: 10, P_WINDOW: 20}),
         "partition": (partition, {}), "loss": (loss, {})}


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in MODES:
        print(__doc__)
        return 64
    mode, bindir, base = sys.argv[1], sys.argv[2], int(sys.argv[3])
    fn, params = MODES[mode]
    root = tempfile.mkdtemp(prefix="pcnext-testnet-")
    t0 = time.time()
    net = Testnet(root, bindir, base, network="test-n5-" + mode, params=params, miner_period_ms=150,
                  validator_extra="catchup_poll_ms = 500\n", follower_extra="catchup_poll_ms = 300\n",
                  cap=ScopeCap({"validator": 150, "follower": 150, "relay": 100, "miner": 100}))
    failed = False
    try:
        net.setup()
        fn(net)
        usage = net.usage()
        say("testnet %s: PASS (%d checks, %.0f s)" % (mode, checks, time.time() - t0))
        for name in sorted(usage):
            u = usage[name]
            if u:
                say("  %-9s RSS %.1f MB (peak %.1f MB), CPU %.1f s" % (name, u[0] / 1024, u[1] / 1024, u[2]))
        net.shutdown(clean=True)
    except Exception as e:  # noqa: BLE001
        failed = True
        say("testnet %s: %s" % (mode, e))
        net.shutdown(clean=False)
    finally:
        for p in net.procs.values():
            p.kill()
        if os.environ.get("PCNEXT_NET_KEEP") or failed:
            say("kept " + root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
