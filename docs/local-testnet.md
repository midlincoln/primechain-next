# The local testnet (A3.2 N5, 2026-11-30)

**Status: built for review; the 24-hour run is in progress** (branch `a3.2-n5`). Code:
`next/tools/relay.cpp` (the relay, `primechain-next-relay`), `next/tools/testnet/` (`testnet.py`, the
testnet; `scenarios.py`, the scenario tests; `longrun.py` with `run24.sh`, `stop.sh`, `summary.sh`, the
long run). Tests: `ctest -R next_testnet`. It follows the N5 row of `a3.2-plan.md`.

The testnet is the three validators, a follower and two reference miners on one machine, on 127.0.0.1,
with a small **relay** between the validators so that the consensus simulation's crash, partition and
loss scenarios run against real processes:

```
             miner-a (127.0.0.2) ──► public ports of v0, v1, v2 (the first that answers)
             miner-b (127.0.0.4) ──► follower ──► v2's public port (forwarded submissions)
             wallet  (127.0.0.3) ──► a validator's public port (Alice -> Bob transfers)

   v0 ◄──► relay ◄──► v1          every `peer` and `block_peer` line of a validator points at a relay
     ▲                ▲           route; the relay forwards to the real port
     └──► relay ◄──► v2
   follower ──► block-file ports of v0, v1, v2 (direct)
```

The miners, the follower and the wallet talk to the validators directly: like the simulation's miner,
they stand outside every partition. Miner-a reaches whichever validator answers first; miner-b mines
through the follower, whose upstream is v2. So in every 2|1 split at least one miner feeds the majority.

## The relay: `primechain-next-relay --config FILE`

A test tool (not a part of the protocol). One poll loop, one thread, about 700 lines of C++ that link
nothing of Next.

```
control = DIR/relay.sock                        # local control socket (mode 0600)
seed = 1                                        # random seed of the drops, delays, duplicates
route = 19910 127.0.0.1:19901 v0 v1 frame       # v0 dials v1's validator link
route = 19920 127.0.0.1:19907 v0 v1 stream      # v0 fetches block files from v1
```

A route listens on 127.0.0.1 and forwards to its target. `FROM` is the node that connects, `TO` the node
connected to, so every byte has a direction (FROM → TO, or back). There is one route per ordered pair of
validators for links (only the side with the smaller key ID dials, N2, but the relay does not need to
know which) and one per ordered pair for block files. Ports 8339–8341 and 9339–9341 are refused.

**Frames, not bytes.** On a frame route the relay reads each frame's 4-byte length (`wire-format.md`) and
acts on whole frames; it reads the type byte only to leave the handshake (HELLO, AUTH) alone, so a link
can always open. It decodes nothing else and checks nothing. A stream route (block files) forwards bytes
as they come; it can only be cut.

| Control command (one line per connection) | What |
|---|---|
| `set A B drop=P delay=MS jitter=MS dup=P reorder=P` | frames from A to B (A or B may be `*`; the most specific rule wins): dropped with probability P, delayed by MS plus a uniform jitter, sent twice with probability P, held back and sent after the next frame with probability P (or after 500 ms) |
| `both A B ...` | the same rule in both directions |
| `partition v0,v1\|v2 [cut\|blackhole]` | splits the nodes into groups; nothing passes between groups. **cut** closes the connections between groups and refuses new ones (the peer looks unreachable; the dialer backs off). **blackhole** keeps the connections open on frame routes and swallows every frame (the peer looks silent; links stay up, handshakes time out). Block-file routes are always cut. |
| `heal` | ends the partition (rules stay); `clear` ends both |
| `cut A` | closes A's connections once (they reconnect) |
| `stats` | the partition, the rules, and per route: connections, refused, cut, frames, bytes, dropped, duplicated, reordered, blackholed, delayed |

Delays keep the link in order (as TCP would): a frame never leaves before the one before it, unless the
`reorder` rule moves it. Duplicates and reordering happen on the TCP stream between two validators, which
a real network cannot do (TCP would hide them); they test that the validators accept a frame twice or late
without harm, which a reconnect with re-sent votes can also cause.

## The scenarios: `ctest -R next_testnet` (`scenarios.py`)

Each test starts its own testnet (fresh keys and genesis, ports 19900 and up, each process in its own
`systemd-run --user` scope with a memory cap, as the N2–N4 tests do; miners at a 150 ms pace), runs its
steps, and after each one **pauses the two miners (SIGSTOP, by their PIDs) until all five nodes (the
three validators and the follower) report one height, one tip and one header state root, the validators
also one live state root and mode `consensus`**, then lets the miners go on. Every tip any node reports is
recorded: two tips at one height, or a `safety_fault`, fails the test at once.

| Test | From the simulation | What it does |
|---|---|---|
| `next_testnet_crash` | `crash`, `restart` (and the N2 `next_net_restart`) | SIGKILL each validator in turn: the two others and the follower go 3 blocks on; it restarts (`restored`), decides again, all agree. Then a wallet transfer Alice → Bob is included and every validator shows Bob's 1,000. |
| `next_testnet_catchup` | `partition` (the isolated node catches up), N4 | K = 10, W = 20: v2 is killed while v0 and v1 go 30 blocks on (past the window); on restart it catches up by block files (through the relay), joins consensus, all agree and decide again |
| `next_testnet_partition` | `partition` (2\|2 and 3\|1 with n = 4 there; here 2\|1 and 1\|1\|1 with n = 3) | each validator isolated in turn (v0 cut, v1 blackhole, v2 cut, and v2 killed and restarted while cut off): the majority goes 4 blocks on, the isolated one does not advance; healed, all agree. 1\|1\|1: no height moves for 15 s; healed, progress and agreement |
| `next_testnet_loss` | `partition` (20% loss), `fuzz` (delays, reordering) | every link: 20% of frames dropped, 30 ms + up to 60 ms delay, 5% duplicated, 5% reordered; 10 blocks are decided, a transfer is included, the relay's counters show every kind of fault; cleared, all agree |

Not ported, and why:
- **byzantine4, byzantine3, rings_byzantine** (an equivocating validator): needs a validator that signs two
  values, which the relay cannot make (it forwards signed frames; it cannot sign). They stay in the
  simulation; a test-only "equivocate" switch in the validator would be a step of its own.
- **rings, rings_crash, rings_partition** (ring batches): the reference miner does not mine rings yet
  (`miner-and-wallet.md`), so the processes have no ring traffic to carry. When it does, the same scenarios
  run unchanged with a ring miner added.
- **g2** (a lost proposal in one exact round, then a crash): needs frame-by-frame timing that only the
  simulation's scheduler gives; the loss and kill scenarios cover the same code with random timing.
- **retention, header, governance, fuzz**: rules of the core, not of processes; the long run exercises
  retention (K = 100, W = 50) for hours.

## The long run (`run24.sh`, `longrun.py`)

```
next/tools/testnet/run24.sh OUT_DIR BUILD_DIR [HOURS=24] [BASE_PORT=20200] [MINER_PERIOD_MS=4000] [longrun options]
OUT_DIR/bin/summary.sh        # the summary from the CSV, at any time
OUT_DIR/bin/stop.sh           # stop cleanly (writes summary.txt)
```

`run24.sh` copies the binaries and scripts to `OUT_DIR/bin` (a rebuild never changes what the run
restarts) and starts the runner detached (`setsid nohup`). The nodes' data lives under
`/tmp/claude-UID/pcn5-<name of OUT_DIR>` (a Unix socket path holds at most 107 bytes), linked as
`OUT_DIR/net`. Extra options for shorter trials: `--fault-min M --fault-max M` (minutes between faults) and
`--faults kill,outage,stop,partition21,partition111,loss,follower,relay` (which kinds). Outputs:
`samples.csv`, `events.log` (every fault, heal, agreement, transfer, stop reason), `summary.txt` at the end.

**Gentle on purpose: this host runs the live v1 validator on one vCPU.**

- **Pace:** each of the two miners submits at most once every 4 s after something new was decided, so a
  decision comes about every 4 s and a block (a range and its closing prime) about every 7–8 s (measured:
  8 blocks a minute), not every 0.2 s. Round timeout base 2 s, cap 30 s; catch-up polls every 2 s. Retention K = 100, W = 50, so an
  outage of a few minutes is caught up by block files, as on the real hosts after a long stop.
- **Caps:** everything (runner, relay, validators, follower, miners, wallet, v1 status checks) runs in ONE
  `systemd-run --user --scope` with `MemoryMax=600M MemorySwapMax=0 CPUQuota=25%`, under `nice -n 19`. The
  scope is delegated (`Delegate=yes`): the runner moves itself into a `supervisor` child group and gives
  each process its own child group with `memory.max`: validators 150 MB, follower 100 MB, relay and miners
  60 MB, no swap.
- **Safety stops** (checked every 10 s, the v1 check every minute): available memory (`MemAvailable`, the
  `available` of `free -m`) under 400 MB; v1's status check (`timeout 30
  ~/primechain/build/primechain-client status 127.0.0.1 8339`, read-only) returning nothing twice, 10 s
  apart; two tips at one height or a safety fault on any node (the data is kept as evidence). The runner
  then stops only its own processes (by the PIDs it started), logs why in `events.log` and writes
  `summary.txt`. `stop.sh` falls back to `cgroup.kill` of the run's own scope if the runner does not exit.
- **Faults:** every 15–30 minutes one of: SIGKILL a validator for 20–90 s; a long outage (SIGKILL, 4–8 min,
  caught up by block files); a clean stop for 30–60 s; a 2|1 partition (cut or blackhole, 2–5 min); 1|1|1
  (1–3 min); loss on every link (10–30% drop, delay, jitter, 5% duplicates, 5% reordering, 3–6 min); SIGKILL
  the follower; SIGKILL the relay (every link drops at once). Never two validators down at once. After the
  heal the runner waits for all five nodes to agree (opportunistically, then with the miners paused) and
  logs how long it took.
- **Transfers:** Alice → Bob, 1,000 micro-units, every 8–12 minutes in quiet periods, waiting for inclusion.
- **Every minute** (`samples.csv`): heights of the five nodes, the top height and blocks in the last
  minute, whether all five are on one tip, the count of disagreements, a stall flag (no new block for
  5 minutes with every validator up and no partition), available memory, v1's status, the scope's memory,
  RSS (MB) and CPU (% of one core over the minute) of every process, transfers, unexpected exits (a process
  that died untold is logged with its last lines and restarted), faults, heals, data on disk.

The 24-hour run started on 2026-11-30 is in `/tmp/claude-1000/-home-primechain/8a55765b-2248-475b-b2dd-8347ea7276d6/scratchpad/n5/run24/`
(results: N5 section of `next/README.md` once it ends).

**It needs the user's systemd manager to live.** `loginctl` shows `Linger=no` for this user, so if the last
login session of `primechain` ends, systemd stops the user manager and with it every user scope, this run
included (the validators get SIGTERM and save their state; the runner may not write its summary, but
`summary.sh` works from the CSV). Enabling linger (`loginctl enable-linger primechain`) would let it run on
after a logout; that is a host setting, left to the founder.

## Measured (this host, 2026-11-30)

| | |
|---|---|
| `ctest -R next_testnet` | 4 of 4 passed, 160 s in all (crash 29 s, catchup 25 s, partition 73 s, loss 33 s) |
| loss test | 20 blocks under 20% loss, delay, 5% duplicates, 5% reordering; a transfer included; every kind of fault counted by the relay |
| per process, tests (150 ms pace) | validators 11.5–12.7 MB RSS, follower 10 MB, miners 8.6 MB, relay 4.5–5 MB |
| trial long runs (12 and 15 min, a fault every 1–2 min) | 9 faults (relay and follower SIGKILL, loss, clean stops, SIGKILL, 2\|1 blackhole), all healed; all five nodes agreed 10–20 s after each heal; no disagreement, no stall; a stopped validator 33–41 s behind caught up by block files |
| 24-hour run, first 10 minutes (4 s miner pace) | 8 blocks per minute (about 480 per hour, a decision every ~4 s); all five nodes on one tip in every sample; validators 13 MB RSS and 1.2% CPU each; follower 8.8 MB, 0.15%; relay 3.2 MB, 0.25%; miners 7.5 MB, under 0.1%; whole scope 39 MB |

The 24-hour figures are completed by `summary.sh` when the run ends.
