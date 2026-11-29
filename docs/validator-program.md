# The validator program (A3.2 N2, 2026-11-29)

**Status: built for review** (branch `a3.2-n2`; the public port, N3, on branch `a3.2-n3`, below). Code: `next/validator/` (`main.cpp`, `config.cpp`,
`daemon.cpp`), the durable state in `next/src/durable_file.cpp`; tests `next/tests/net_tests.cpp`
(`ctest -R next_net`). It follows small rules 2, 3, 4, 5 and 7 of `a3.2-plan.md`, and the wire format
of `wire-format.md`.

One program, `primechain-next-validator`, with subcommands (rule 3, F11). One thread runs one event
loop that feeds the consensus `Node` (A3.1) with a real clock: frames from peers (`receive`), its
deadlines (`tick`, at `nextDeadline()`), and, on test networks, an in-process miner.

## Subcommands

| Command | What |
|---|---|
| `init --data-dir DIR --network ID` | creates DIR (mode 0700) with three new ML-DSA keys, `consensus.key`, `payout.key`, `miner.key` (mode 0600), and `record.txt`, the validator record binding the consensus key to the payout address, signed by both (D10, D18). Prints the key ID. Refuses a directory that already holds keys. |
| `genesis --network ID --out FILE RECORD...` | the genesis file from the validators' record files; prints the genesis hash |
| `run --config FILE` | runs the validator until `stop`, SIGTERM or SIGINT |
| `status --config FILE` | the status, over the operator socket |
| `stop --config FILE` | stops it cleanly, over the operator socket (state saved, links closed) |
| `version` | the build commit |

Catch-up from block files (N4) and store tools will be further subcommands.

## Files

| File | Contents |
|---|---|
| config file | `key = value` lines, `#` comments; unknown keys are refused (below) |
| genesis file | text: `network <id>`, one `validator <hex of the canonical record>` line per genesis validator, optional `parameter <id> <value>` lines (starting values, D20). The **genesis hash** is sha3 over the policy digest (network, limits, starting parameter table), the genesis validator set's digest and the hash of the genesis tip. |
| `DIR/consensus.key`, `payout.key`, `miner.key` | `PCNXKEY1` ‖ public key ‖ secret key ‖ SHA3-256; a bad checksum, or a mode readable by others, refuses to start |
| `DIR/record.txt` | the validator record (hex), for the genesis file |
| `DIR/LOCK` | held (flock) while a validator runs on DIR; a second process on the same DIR is refused |
| `DIR/control.sock` | the operator socket, mode 0600 (rule 7) |
| `DIR/chain/blocks.dat`, `blocks.idx`, `snapshot.dat`, `rings.*`, `rows.dat`, `miners.dat` | the engine's Store (D19, B3.5), unchanged |
| `DIR/chain/consensus.dat` | the consensus state (`consensus::Durable` without its certificates): `PCNXCONS` ‖ version ‖ length ‖ state ‖ SHA3-256; replaced atomically (temp file, fsync, rename, fsync of the directory) when it changes |
| `DIR/chain/certs.dat` | the certificates the node keeps (A3-3 retention), append-only frames: length ‖ a check of the length ‖ (h, k, certificate) ‖ SHA3-256; fsynced; compacted (rewritten atomically) when it holds more than twice what is kept, plus 1,000 |

**Corruption refuses to start, with the file and the reason named; nothing is recreated silently
(D19).** A bad magic, version, length or checksum in either state file; one of the two missing; a
chain store past genesis without consensus state; consensus state without a block file; or any
corruption the Store itself detects. The only repairs are those of an interrupted append: the last,
incomplete frame of `certs.dat` is cut away, as the Store does for `blocks.dat`; and a first start
that stopped before its first save (the store at genesis, no state yet: nothing was signed or sent)
starts again as new.

### Config keys

| Key | |
|---|---|
| `network` | the network ID (must match the genesis file) |
| `data_dir` | DIR above |
| `genesis` | the genesis file |
| `listen` | `address:port` for validator links (numeric IPv4); 9340 on the real hosts (rule 5), 19340 and up in tests |
| `peer` | `address:port key-id`, one line per other validator: where to reach it and the key expected there (the key ID is the first 8 bytes of sha3 of its consensus key, in hex) |
| `queue_bytes`, `queue_frames` | the send queue per peer, at most (default 32 MB and 10,000 frames) |
| `dev_miner` | `on` or `off` (default): test networks only (the network ID must start with `test-`) |
| `dev_miner_period_ms`, `dev_miner_chunk` | the dev miner's pace (default 250 ms) and largest range (default 1,000) |

Ports 8339–8341 (v1) are refused in any `listen` or `peer` line. **Startup fails if the port is
taken** (`cannot listen on …: Address already in use`); there is no fallback and nothing else is
touched. `SO_REUSEADDR` is set so that a restarted validator can bind while old connections are in
TIME_WAIT; on Linux it does not let two sockets listen on one port.

## Validator links

One TCP link per pair of validators, dialed by the one with the smaller key ID (the other only
accepts), so there are never two links racing. Links are not encrypted (rule 2). A dial that fails
is retried with backoff: 250 ms, doubling to 10 s, back to 250 ms once a link is up.

### Handshake (F12)

Each side sends **HELLO** first, as soon as the connection is open: protocol version, network ID
(in full), genesis hash, build commit, its consensus public key and 32 random bytes (its challenge).
On the other's HELLO a side checks, in order, and refuses (logs `handshake refused: <reason>` and
closes) on:

- an unknown protocol version;
- another network (already refused from the frame header by the network tag, `wrong network`);
- another genesis hash;
- its own key, or a key **not in the active validator set** (the engine's set at its tip);
- on a dialed link, a key other than the one configured for that address.

Then it sends **AUTH**: its consensus-key signature (ML-DSA, the key the validator set already
uses) over `linkAuthPayload`: a domain, the network ID, the genesis hash, the *other side's*
challenge, its own challenge, its own key and the other's key. On the other's AUTH it verifies the
signature with the key from that HELLO; a failure is refused (`the key proof does not verify`).
Only then is the link up (`link up … validator=i build=…`). Before that, any frame other than the
expected HELLO, then AUTH, is refused from its header, before its body is read, so an
unauthenticated connection never makes the validator allocate more than a HELLO (4.5 KB) or an AUTH
(8.2 KB). HELLO and AUTH after the handshake are refused too. A handshake must finish within 10 s;
at most 16 inbound connections may be in their handshake at a time.

HELLO (type 5) and AUTH (type 6) are new wire types, validator links only, with fixed limits
(`wire-format.md`). A newer authenticated link to the same validator replaces an older one (after
a restart the old one may be half dead).

With no encryption, a link proves who is at the other end when it opens; it does not protect the
bytes after that. Everything carried is either signed (proposals, votes, certificates,
submissions) or harmless (requests, status), as rule 2 assumes.

### What a link carries

Validator-side types only (`wire.cpp` sides): a frame of a type not allowed on validator links is
refused from its header. After the handshake: PROPOSAL, VOTE, DECISION, SYNC_REQUEST and the
submissions go to the `Node` (from = the peer's index in the active set, looked up again for every
frame; a peer whose key has left the set is closed); STATUS_REQUEST is answered with STATUS;
BLOCKS_REQUEST and BLOCKS_CHUNK are accepted and ignored until N4. Frames are checked against the
limits in force at the node's tip, or, for one block after a vote changed a limit, the larger of
the old and new value (`wire::transitionValues`).

### Send queue (bounded) and its policy

Each link has a queue of encoded frames, at most `queue_frames` (10,000) frames and `queue_bytes`
(32 MB). **A frame that would go over either bound closes the link** (logged `send queue full`):
the frame is not dropped silently while the link stays up, because a gap in a peer's votes looks
like a slow peer for ever. After closing, the dialer reconnects with backoff and consensus repairs
the rest: a node re-sends its own votes on its retransmission timer (every 2 × the timeout base),
and a peer behind asks for the decisions it missed (SYNC_REQUEST, the recent window of A3.1). A link
whose queue has not moved for 30 s is also closed (`send stalled`). Frames are encoded once per
message; a message its own limits refuse is not sent (`not sent: …`, which an honest node never
logs: the builders stop at [72], below).

Public traffic (miners, wallets) has its own port and queues (N3, F13, "The public port" below);
nothing on these links is shared with it. STATUS (to a STATUS_REQUEST on a link) has the N3 fields too.

## Persistence before send (rule 4)

Every event is: hand the message (or deadline, or dev-miner tick) to the `Node`; write and flush the
node's durable state (`DurableFile::save`: append new certificates to `certs.dat`, then replace
`consensus.dat` if its bytes changed); only then queue what the node produced for its peers. So no
vote or proposal leaves before the state that signed it is on disk.

The `Node` also has a **before-decide hook**: just before it applies a decided value to the engine,
it saves its state with a `Deciding` record (the decision and the instance's keys, set digest and
proposer candidates). Applying a prime seals a block in the Store and applying a ring batch appends to
the rings file, so a process killed inside that step could otherwise restart with a Store one
decision ahead of its saved state (which `Node::restore` refuses). With the record, `restore`
finishes the decision: it applies the value only if the Store does not hold it yet (a prime: the
block at that height; a ring batch: the same batch last in the rings file; a range: never stored
until its block is sealed), then does what `decide` does after applying (skip counters, the previous
instance, the next instance). The instance after it starts afresh; nothing was signed in it.

`next_net_state` tests both cases in process (a prime the Store holds, a range it does not), the
round trip of the state file, and its corruption checks.

## Operator socket (rule 7)

`DIR/control.sock`, a Unix socket created with mode 0600: only the validator's user can connect.
One command line per connection, one reply. Commands now: `status` (network, build, genesis, key ID,
validator index, height, tip, accepted frontier, instance and round, decisions since start, state
writes, refused frames and handshakes, memory, and one line per link with its state and queue) and
`stop`. There is no TCP form and no switch to allow one. More commands (peers, maintenance,
snapshots, keys) come later on the same socket.

## Logs

One line per event on stderr, UTC timestamps: `start build=… network=… genesis=… key=… index=…
listen=… height=… restored|new` (F12: the build commit at startup), `decided h= k= kind= round=
value= height= tip=` (F19), `link up …`, `link closed …: <reason>`, `handshake refused: <reason>`,
`startup failed: <reason>`, `fatal: <reason>` (a failed state write stops the process: it cannot go
on safely), `stopped height=… peak_rss_kb=…`.

## The dev miner (test networks only)

So that three processes could decide blocks before the public port existed, `dev_miner = on` makes
the validator mine in process with its `miner.key`: every `dev_miner_period_ms` it builds the next
range (up to `dev_miner_chunk` composites, divisors by trial division) or, once the gap is covered,
the closing prime with a Pratt witness, from its own engine's view, hands it to its own node, and
relays it to its peers (submissions are allowed on validator links). It handles small numbers only.
It is refused unless the network ID starts with `test-`. The reference miner (a separate program,
rule 3, `miner-and-wallet.md`) replaces it for anything else; from N3 both build their work with the
same shared code (`mining.hpp`), and the tests mine with the reference miner except `next_net_handshake`
and `next_net_corrupt`.

## The public port (A3.2 N3)

**Status: built for review** (branch `a3.2-n3`). Miners and wallets connect to the public port
(`public_listen`, 9339 on the real hosts, rule 5; 19400 and up in tests). The reference miner and
wallet are in `miner-and-wallet.md`. There is no handshake: anyone may connect, nothing is
authenticated, and every frame is checked from its header against the **public side** of the wire table
(rule 7):

- accepted: the submissions RANGE, PRIME, TRANSFER, GOVERNANCE, RING_COMMIT, RING_PAYEE, RING_REVEAL,
  RING_WORK; STATUS_REQUEST; ACCOUNT_REQUEST (proposed in N3);
- refused from the header, the body skipped unread, the connection kept: every validator-side type
  (PROPOSAL, VOTE, DECISION, SYNC_REQUEST, HELLO, AUTH, BLOCKS_*), unknown types, a body over its
  type's limit; a reply type sent as a request (STATUS, SUBMISSION_RESULT, ACCOUNT) after decoding;
- refused and the connection closed: a length below the header or above every public limit, another
  wire version, another network (the stream cannot be trusted any more).

Every refusal is answered with a SUBMISSION_RESULT (code refused or busy, the reason; the hash is all
zero when the body was not read). A STATUS_REQUEST is answered at once with STATUS (which from N3 also
carries the chain and accepted frontiers). A submission or an ACCOUNT_REQUEST is queued for its check.

### Per-client limits

**A client is its IPv4 address** (a choice of N3, a proposal): every connection from one address shares
its limits. Keys are not used, because a key costs nothing to make and an address does; a miner behind
a shared address (NAT, a pool) shares its limits, which validators could later relax per key once
miners register keys with a deposit. Tests on one machine use several loopback addresses (127.0.0.2,
127.0.0.3, ...), which Linux routes to `lo` without configuration.

| Limit | Parameter | Start | What happens |
|---|---|---|---|
| message size | [15] (and [29], [34] for reveals and works) | 256 KB | refused from the header (skipped), or closed if above every public limit |
| pending submissions per client | [15] | 64 | waiting for their check plus accepted and still in the mempool; one more is refused as busy |
| frames per second per client | [74] new | 50 | a token bucket with 2 s of burst; a frame over it is refused as busy, its body skipped |
| bytes per second per client | [75] new | 1 MB | a token bucket with 2 s of burst (at least one largest frame); over it the client is simply not read (TCP pushes back), no violation |
| public connections | [76] new | 256 | one more is told why (busy) and closed |
| connections per client address | [77] new | 8 | the same |
| violations before back-off | [78] new | 6 | refused frames, validator-side types, frames over [74], submissions over [15] and invalid submissions count; at [78] every connection of the address is closed |
| back-off | [79] new | 60 s | the address is refused (told why) for this long |

The limits are parameters (D20): they do not change what is valid, but miners and wallets should meet
the same limits at every validator. [78] and [79] follow v1's `recordClientViolation` (6 violations,
60 s), without v1's exemption of loopback. **Races are not violations:** a range or prime anchored to
an old tip, a range behind the accepted frontier, a transfer whose nonce is already used, and "busy"
answers (a full mempool) are refused without a violation, because an honest miner meets them every
block.

### Separation from validator traffic (F13)

Public traffic has its own listener, connections, buffers and queue, and its own budgets per loop turn;
nothing is shared with validator links (their queues, reads and `Node` events are as in N2). Each turn
of the one-thread loop:

1. consensus deadlines (`Node::tick`), the dev miner, dials, timeouts;
2. `poll` on everything; then the operator socket and **all validator links** (accept, read, flush);
3. if a consensus deadline is already due, the public port is left for the next turn;
4. public replies are flushed; public connections are read, **at most `public_read_bytes` (1 MB) per
   turn in all** and one largest frame per connection, starting after the connection served first last
   time, and stopping as soon as a validator link has bytes waiting (a zero-timeout `poll`);
5. new public connections are accepted (at most 32 per turn), with the caps and back-off;
6. queued submissions are checked: **at most `public_checks_per_turn` (32), for at most `public_check_ms`
   (20 ms), never past a due consensus deadline, and yielding as soon as a validator link has bytes
   waiting**; addresses are served round-robin, so a flooder's backlog does not delay others.

A submission is kept encoded in the queue (decoded objects can be ~40 times larger,
`wire-format.md`) and decoded again when it is checked; the queue holds at most `public_queue_bytes`
(16 MB) in all (one more is refused as busy, no violation). Replies wait in a queue of at most
`public_send_bytes` (1 MB) per connection; a client that does not read them is closed. A connection
silent for `public_idle_ms` (120 s) is closed. Public log lines are limited to 20 per second, so a
flood cannot fill the log. These six are local settings of the loop (config keys below), not
parameters: they bound this validator's work per turn and change nothing anyone may send.

Checking a submission is `Node::submit` (new): the engine's submit function, with the outcome
(accepted, duplicate, refused with the reason) for the SUBMISSION_RESULT; a range, prime, reveal or work
can make the node propose. The checks of one turn are then one event: the state is saved before any
proposal or relay leaves (rule 4).

### Relay (N1 proposal 3)

A validator forwards every submission it accepted **from its public port** to its peers, once, on the
validator links. It never forwards what a peer relayed to it: every pair of validators is linked, so one
hop reaches all. Duplicates are not relayed twice: the hashes relayed are remembered until the next
block (at most 100,000), and `Node::submit` (and `Node::receive` for relayed copies) hands a submission
to the engine once per block. A relayed submission is checked by each peer as before (N2).

### The mempool after every block (F9)

The engine revalidates its mempool after every decision, and N3 counts what it drops
(`Engine::mempoolDrops`, statistics, not state; in `status` as `mempool_dropped`): queued ranges that
end at or below the new accepted frontier, ranges and other primes anchored to the previous tip after a
block, transfers whose nonce is used, or whose fee or outputs a voted [5] or [6] now refuses (checked
without the signature again), transfers over [8] (the oldest are kept), stale governance transactions,
ring commits and payees with used nonces, reveals that no longer match a commit, works whose segments
are all recorded. Included submissions are not counted. N3 also bounds the waiting part of [8]: at most
[8] transfers wait (and as many governance transactions, ring commits and ring payees), refused as busy
before the signature is checked. After every decision the validator also releases its clients' pending
submissions that are no longer in the mempool (`Engine::mempoolHashes`).

### Config keys (N3)

| Key | |
|---|---|
| `public_listen` | `address:port` of the public port (off when absent); must differ from `listen`; 8339–8341 refused |
| `public_queue_bytes` | queued submissions in all, at most (default 16 MB; 1 MB – 1 GB) |
| `public_checks_per_turn` | submissions checked per loop turn, at most (default 32; 1 – 10,000) |
| `public_check_ms` | and for at most this long (default 20 ms; 1 – 1,000) |
| `public_read_bytes` | bytes read from public connections per turn (default 1 MB; 64 KB – 64 MB) |
| `public_send_bytes` | replies waiting per connection (default 1 MB; 256 KB – 64 MB) |
| `public_idle_ms` | a silent public connection is closed (default 120 s; 1 s – 1 day) |

`status` on the operator socket now also reports the mempool (`mempool`, `mempool_dropped` and its
detail) and the public port: connections, clients, backed-off addresses, the queue, pending
submissions, and counters (refused connections by cause, frames, refused frames, rate- and
pending-limited, busy, violations, back-offs, checked, accepted, duplicates, refused, stale, relayed,
results, statuses, accounts, released, turns cut by count, time or a deadline, and turns yielded to
validator links).

### Tests (N3)

| Test | What |
|---|---|
| `next_net_three`, `next_net_restart` | as in N2, now mined by the reference miner over the public ports (no dev miner); in `restart` the miner moves to another validator when its own is killed |
| `next_net_public` | three validators; the miner talks only to validator 0's public port; validator 0 accepts and relays each submission once, validators 1 and 2 get the work only by relay (and relay nothing), at least 80% of decisions are in round 0 (all were), STATUS carries the frontiers, pending submissions are released, an honest miner causes no violation |
| `next_net_public_flood` | see Measured below |
| `next_net_public_limits` | one validator: a RANGE over [15] is refused and skipped and the connection goes on, a length above every public limit closes it; all eight validator-side types are refused from the header; [15] = 4: ten valid transfers waiting for a missing nonce, 4 accepted and pending, 6 busy; [74] = 5: 30 STATUS_REQUESTs at once, 10 answered, 20 rate-limited; [75] = 128 KB/s: 1 MB of frames read in 5.8 s, every frame answered |
| `next_net_public_caps` | [77] = 3: a fourth connection from one address is told why and closed; [76] = 6: a seventh in all too; after one closes, a new address is served |
| `next_net_public_backoff` | [78] = 3, [79] = 3 s: three validator-side frames close the connection and back the address off; it is refused at once with the reason while another address is served; after 3 s it is served again; logged and counted |
| `next_net_public_wallet` | three validators and the miner; the wallet shows Alice's holdings, sends 1,000 micro-units to Bob, waits until it is included, and all three validators show Bob's 1,000 |
| `next_net_public_mempool` | in process: `Node::submit` gives accepted, duplicate and refused; two transfers with nonce 1 and one with nonce 3 wait; after the block the included one is gone, the other nonce-1 transfer is dropped and counted, nonce 3 still waits; of two queued ranges the shorter is dropped when the longer is decided; of two primes the one not decided is dropped (all counted) |

### Measured: the flood (this host, one core shared with the live v1 validator, 2026-11-29)

`next_net_public_flood`: three validators; an honest miner ("pace") on validator 1 keeps consensus fed;
a second honest miner on validator 0; then for 30 s two flood addresses hit validator 0's public port,
reconnecting as soon as they are closed, with bursts of: 100 copies of a correctly built range anchored
to the current tip with a broken signature (the most expensive junk: divisors checked, then one ML-DSA
verification), votes and proposals with junk bodies, undecodable submissions of legal size, 500
STATUS_REQUESTs, an oversized length, 64 KB of random bytes. Rate limits and back-off are raised so high
in this network ([74] 10⁶, [75] 1 GB/s, [78] 10⁶) that they never stop the flood: only the loop's
separation protects consensus. The flooder pauses 15 ms between bursts (it is bounded in CPU: about
2%, and in time).

| | without flood (30 s) | with flood (30 s) |
|---|---|---|
| decisions (validator 0's log) | 141 | 105 |
| decision interval, median / p90 / max | 199 / 285 / 884 ms | 267 / 426 / 757 ms |
| validator 0's lag behind the first other validator to decide, median / p90 / max | 2 / 11 / 43 ms | 5 / 36 / 180 ms |
| honest client on validator 0: accepted / submission round trip median, p90 | 133 / 10, 40 ms | 63 / 38, 241 ms |
| CPU validator 0 / 1 / 2 | 11.3 / 11.3 / 11.1% | 15.4 / 11.7 / 11.6% |
| RSS validator 0 / 1 / 2 (peak) | 19.0 / 18.9 / 18.8 MB | 19.4 / 19.1 / 19.1 MB |

The flood sent 336 MB over 79 connections in 30 s; validator 0 read 30,650 frames, refused 2,807 from
their header or body, checked 1,854 submissions (145 refused as invalid, the rest stale), refused 2,247
over the pending limit, closed 80 connections, and yielded its public work to validator links 311 times.
The test requires the median interval under the flood within 1.5 times the baseline plus 100 ms, the
flooded validator's median lag within 250 ms, and the honest client's submissions accepted during the
flood. Three runs gave medians of 164 → 302 ms, 166 → 302 ms (before the yield to validator links) and
199 → 267 ms (with it); on this host the timings move with the load of v1 (load average 2–3 on one
core), so they are indications, not benchmarks. Memory stayed under 21 MB per validator (cap 150 MB).


## Measured (this host, 2026-11-29)

See the N2 section of `next/README.md` for the test results, memory and CPU per process.
