# The validator program (A3.2 N2, 2026-11-29)

**Status: built for review** (branch `a3.2-n2`; the public port, N3, on branch `a3.2-n3`; block files,
catch-up and follower mode, N4, on branch `a3.2-n4`, below). Code: `next/validator/` (`main.cpp`, `config.cpp`,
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
| `genesis --network ID --out FILE [--lien-min-grace N] [--auction-blocks N] RECORD...` | the genesis file from the validators' record files; prints the genesis hash. The two options are for test networks: shorter ring mortgage periods, in blocks |
| `run --config FILE` | runs the validator until `stop`, SIGTERM or SIGINT |
| `follow --config FILE` | (N4) runs a follower: no consensus key; it syncs and follows the chain by block files and serves a local public port ("Block files and catch-up" below) |
| `reindex --config FILE` | (T1a) rebuilds a stopped follower's index from its store (`index = true`; "Index and query socket" below) |
| `status --config FILE` | the status, over the operator socket |
| `stop --config FILE` | stops it cleanly, over the operator socket (state saved, links closed) |
| `version` | the build commit |

Catch-up from block files (N4) is part of `run` (a validator that is behind catches up by itself) and of
`follow`; store tools will be further subcommands.

## Files

| File | Contents |
|---|---|
| config file | `key = value` lines, `#` comments; unknown keys are refused (below) |
| genesis file | text: `network <id>`, one `validator <hex of the canonical record>` line per genesis validator, optional `parameter <id> <value>` lines (starting values, D20), and on a test network optional `lien_min_grace <blocks>` and `auction_blocks <blocks>` lines (a ring mortgage's least grace and its auction; without them 30 days and a week, 345,600 and 80,640 blocks). Both are part of the policy digest, so nodes that differ refuse each other. The **genesis hash** is sha3 over the policy digest (network, limits, starting parameter table), the genesis validator set's digest and the hash of the genesis tip. |
| `DIR/consensus.key`, `payout.key`, `miner.key` | `PCNXKEY1` ‖ public key ‖ secret key ‖ SHA3-256; a bad checksum, or a mode readable by others, refuses to start |
| `DIR/record.txt` | the validator record (hex), for the genesis file |
| `DIR/LOCK` | held (flock) while a validator runs on DIR; a second process on the same DIR is refused |
| `DIR/control.sock` | the operator socket, mode 0600 (rule 7) |
| `DIR/chain/blocks.dat`, `blocks.idx`, `snapshot.dat`, `rings.*`, `rows.dat`, `miners.dat` | the engine's Store (D19, B3.5), unchanged |
| `DIR/chain/consensus.dat` | the consensus state (`consensus::Durable` without its certificates): `PCNXCONS` ‖ version ‖ length ‖ state ‖ SHA3-256; replaced atomically (temp file, fsync, rename, fsync of the directory) when it changes |
| `DIR/chain/certs.dat` | the certificates the node keeps (A3-3 retention), append-only frames: length ‖ a check of the length ‖ (h, k, certificate) ‖ SHA3-256; fsynced; compacted (rewritten atomically) when it holds more than twice what is kept, plus 1,000 |

| `DIR/last-signed` | network ID, the last height this validator may have signed in, and the height it is silent up to; replaced atomically before anything signed in a new height is sent |

**What this validator signed (2026-12-28).** Two different votes for one step remove a validator for good, so
the program must not make one by forgetting. `last-signed` is outside `chain/`: if the chain directory is
deleted or rolled back, the validator catches up, joins, and signs nothing until the height in the file is
closed by the others. If a catch-up ends at the height where the validator left consensus, it goes on with
the votes it had signed (`catch-up: resumed with the votes of before`). Two limits:
- **One key, one machine.** Never start a copy of DIR elsewhere while the first may still run, and never restore
  DIR from an old backup: the file would be old too.
- If so many validators lost their chain directory at once that the rest is no quorum, the height
  can never close, as all of them stay silent. The operators must then agree, and be sure that no votes for
  that height are still around, before they delete `last-signed`.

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
BLOCKS_REQUEST is answered with a BLOCKS_CHUNK within [72] (N4; the catch-up client itself uses the
block-file port), and BLOCKS_CHUNK is ignored. Frames are checked against the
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
before the signature is checked.

**Which goes first (2026-12-27, `engine_queue.cpp`).** Transfers, notes and bank transactions go into a
block by their fee per piece (monetary-layer.md, "Payments in pieces"), the best paying first and equal
ones in the order they arrived; each sender's own keep their nonce order. So a small payment at the smallest
fee goes before a list of a thousand outputs at the same fee. A second transaction with the same nonce and a
higher fee is tried before the first. When a list is full (parameter 8, or 32 MB), a newcomer that pays more
per piece takes the place of the worst; a transaction counts for no more than those its sender has waiting
before it, and for nothing while a nonce before it is missing. This is each validator's own policy, not a
rule of the chain. The other kinds go in the order they arrived.

After every decision the validator also releases its clients' pending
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


## Block files and catch-up (A3.2 N4)

**Status: built for review** (branch `a3.2-n4`). Code: `next/validator/blocks.cpp` (the chunk builder
and the catch-up client), the block-file port, the modes and the follower in `daemon.cpp`, the seal in
`consensus_messages.hpp`, the seal file and the catch-up marker in `durable_file.cpp`,
`Engine::applyFetchedHeight` and `Engine::storedHeight`, `Node::join`; tests `next_net_catchup*` and
`next_net_follow` in `net_tests.cpp`. It follows the N4 row of `a3.2-plan.md` (F6, F7, F18) and A3-4.

### The block-file port

`blocks_listen` (9341 on the real hosts, rule 5; 19600 and up in tests). Anyone may connect (block files
are public data). A client may send only BLOCKS_REQUEST and STATUS_REQUEST, one at a time: the next
request is read only once the reply is sent, so a client cannot queue work; any other type is refused
from its header and closes the connection. The public port's limits apply here too, counted separately:
[76] connections, [77] per address, [74] requests per second, [78] violations then [79] seconds of
back-off. No new parameter: what a block-file server sends is bounded by what it is asked, one chunk at a
time, and by two local settings below. Chunks are built from the Store's canonical bytes (no decoding),
round-robin over the waiting clients, at most `blocks_serve_bytes` per loop turn, after consensus
deadlines and validator links, yielding as soon as a validator link has bytes waiting (as the public port
does, F13). A chunk holds at most 1,000 heights and about `blocks_chunk_bytes`, but always at least one
height: on this side the frame limit is derived so the largest valid height fits (`wire-format.md`,
"Block files"). BLOCKS_REQUEST is also answered on validator links, within [72].

Each height is its block, its ring batch if any, and its **seal** when the node keeps the certificates of
that height (A3-3: every height of the last W, every K-th, both sides of a set change): the certificate
of the prime decision, the signed closing prime and the certificate the value embedded
(`wire-format.md`). Validators write a seal for every block they seal (`chain/seals.dat`, append-only,
checksummed frames, the last incomplete frame cut away, anything else refuses to start; compacted to the
kept heights once it holds more than twice as many plus 1,000) and serve the ones whose certificates are
kept.

### Catch-up

A validator has two modes. In **consensus** (a `Node`) it asks its `block_peer`s for STATUS every
`catchup_poll_ms`; when one is `catchup_gap` (3) or more blocks ahead for 5 s, or at once after a start
before anything was decided, it **catches up**: it saves its state, writes the catch-up marker
(`chain/catchup.dat`), drops the Node (the open block's decisions stay in `consensus.dat`), reopens the
engine on its Store and fetches blocks. A node only a block or two behind is left to the decision window
(SYNC_REQUEST, A3.1), as before.

The client talks to one peer at a time over a non-blocking connection in the one event loop (rule 3):
STATUS (a peer with another genesis is dropped), then BLOCKS_REQUEST from the local tip + 1,
`catchup_batch` heights at a time. **Every height is verified before it is applied:**

1. **Hash chain:** the first block must name the local tip, each next one the previous block.
2. **Certificate:** heights are staged on disk (`staging.dat`, never in the Store) until one arrives with
   a seal. The seal is checked against the validator set active at the segment's start, from the local
   state (`checkSeal`): the header must name that set, the rebuilt value must hash to what the
   certificate signed, and a quorum of the set must have signed it. Through the hash chain it vouches for
   the whole segment. A set change always has seals on both sides (A3-3), so a segment never spans one;
   following changes along the way is applying the blocks, whose state holds the next set.
3. **Mathematics:** each height of the verified segment is checked as in a replay (`applyFetchedHeight`:
   the ring batch as a certified batch, `applyCertifiedRingBatch`, then every range and divisor, key,
   transfer, reward, distribution and the header with its state root) in a dry run, and only then applied
   and persisted. At most `catchup_apply_ms` (50 ms) of applying per loop turn.

**Retry, drop, back-off.** A peer that times out (no progress for `catchup_timeout_ms`), fails or closes is
retried with back-off (1 s, doubling to 30 s) and the next peer is used. A peer that serves a bad block (a
chunk that does not decode, a broken hash chain, a seal that does not verify, a block whose contents do
not match its certified header) is **dropped** for `catchup_ban_s` (600 s) and logged
(`catch-up: dropped peer … it served a bad block: <why>`); what it staged is discarded and the next peer
continues from the local tip. Heights already applied are kept: they were verified.

**Progress kept, restart resumes.** The Store is the progress: a node killed during a catch-up restarts
from its tip (the marker says it was catching up; `start … catching-up (resumed from the store)`), and the
staging file it left is discarded (it was unverified).

**Joining consensus.** Once every block peer has answered since the last height applied and none is
ahead, the validator joins at its tip (`Node::join`): the next instance (tip + 1, 0), the certificate of
the tip's prime decision from its verified seal and the set that signed it, the certificates kept (those
of `consensus.dat` up to the height it left at, and those of the seals received). The state is rewritten
and the marker removed (`catch-up: joined consensus at height …`). (A validator back at the height it left goes on
with its own saved state instead, see "What this validator signed".) The open block's decisions then come by
the decision window as before. **Proposer-skip counters start at zero after a catch-up** (a choice, see
below).

**Rollback (F6).** If a peer's chain does not continue the local tip (its next block names another parent,
or its tip differs from the local block at that height), the client compares blocks from the top down,
64 heights per request, to find the highest common height f. It then fetches the peer's chain from f + 1
and verifies it as above, with the local validator set. **Only uncertified local blocks are rolled back;
conflicting certified chains halt with evidence.** Before anything is rolled back the node checks whether
it holds a certificate for any local height above f: a seal (its own decisions, or a verified catch-up
segment; the blocks below a sealed one are vouched for by the hash chain) or a certificate in its
consensus state. If it does, a quorum signed both chains (or old keys leaked, A3-3): a **safety fault**.
Nothing is rolled back or switched; catch-up halts (`catchup: halted (safety fault)`), a validator does not
join consensus, the log says `SAFETY FAULT: two certified chains conflict above height f: local … ; peer …`
with both certificates (instance, round, value, signatures), `status` shows `safety_fault`, and
`DIR/safety-fault-<time>.txt` keeps the evidence of both chains (the peer's block, ring batch and seal, the
local block and seal, the local tip). The node keeps serving status and block files until the operator
acts. Otherwise (no local certificate above f), when the peer's seal verifies it rolls back:
`chain/` is renamed `chain.rolledback-<time>` (kept for the operator, nothing deleted, D19) and a new
`chain/` is rebuilt to height f from the old blocks, each checked again as it is applied, with the seals
up to f; then the verified heights are applied. A local ring batch of the open block that differs from the
certified one is rolled back the same way, unless the node holds a certificate for its open block (then it
is a safety fault too). Followers keep their anchor seals (the last, the checkpoints and the set changes)
so they can tell certified heights from others. A validator in consensus is never rolled back directly: it
first falls behind (it cannot decide on a fork), catches up, and the conflict is found there.

### Follower mode: `primechain-next-validator follow --config FILE`

A non-voting node with no consensus key, for miners and wallets that want their own verified copy of the
chain (as in v1, where miners kept a local copy). It syncs from genesis by block files exactly as a
validator catches up, keeps following new certified blocks (it asks its block peers every
`catchup_poll_ms`, and at once when its upstream reports a new block), verifies everything itself and
serves a **local public port** (`public_listen`, 127.0.0.1:9339 unless set; same per-client limits):
STATUS and ACCOUNT from its verified copy; submissions are forwarded to `upstream`, a validator's public
port, and the validator's SUBMISSION_RESULT is passed back (busy when the upstream is unreachable or
silent for 30 s). The open block is not certified data a follower can check, so its STATUS reports the
upstream's accepted frontier and instance when the upstream is at the follower's own tip (advice for the
miner; validators check every range anyway). It keeps no seals and serves no block files. Miners and
wallets stay free of engine code (rule 3): they talk to the follower's public port as to a validator's
(`miner-and-wallet.md`).

| File (follower) | |
|---|---|
| `DIR/LOCK`, `DIR/control.sock` | as for a validator (`status`, `stop`) |
| `DIR/chain/` | the Store (D19), the only state |
| `DIR/staging.dat` | unverified heights of the segment being fetched (discarded at start) |

A follower's config takes `network`, `data_dir`, `genesis`, at least one `block_peer`, optionally
`public_listen`, `upstream` and the catch-up keys below; `listen`, `peer` and `dev_miner` are refused.

### Config keys (N4)

| Key | |
|---|---|
| `blocks_listen` | `address:port` of the block-file port (off when absent); must differ from `listen` and `public_listen` |
| `block_peer` | `address:port` of a block-file port to fetch from, one line per peer (validators: the others' ports) |
| `upstream` | (follower) a validator's public port, where submissions are forwarded |
| `blocks_chunk_bytes` | a chunk served holds about this much, at least one height (default 4 MB; 64 KB – 64 MB) |
| `blocks_serve_bytes` | chunks served per loop turn, at most (default 8 MB; 64 KB – 1 GB) |
| `blocks_idle_ms` | a silent block-file connection is closed (default 120 s) |
| `catchup_gap` | blocks behind a block peer before catching up by block files (default 3; 1 – 10⁶) |
| `catchup_batch` | heights asked per request (default 128; 1 – 1,000) |
| `catchup_timeout_ms` | a session without progress fails (default 15 s; 1 s – 10 min) |
| `catchup_ban_s` | a peer that served a bad block is not used (default 600 s; 1 s – 1 day) |
| `catchup_poll_ms` | the block peers' heights are asked this often (default 1 s; 50 ms – 10 min) |
| `catchup_apply_ms` | verified heights applied per loop turn, at most this long (default 50 ms; 1 ms – 10 s) |

All local settings (D20 "not parameters"): they change nothing anyone may send. `status` adds `mode`
(consensus, catching-up, follow), `state_root`, the catch-up counters (applied, seals verified, chunks,
bytes, sessions, failures, bad peers, rollbacks, one `catchup_peer` line per peer with its state), the
block-file counters and, for a follower, its upstream and forwarding counters.

### Files (N4)

| File | Contents |
|---|---|
| `DIR/chain/seals.dat` | the seals kept (above) |
| `DIR/chain/catchup.dat` | while catching up: `PCNXCATC` ‖ length ‖ (the height left at, below which `consensus.dat`'s certificates stay valid; the Store's tip when written; the keys and digest of the set that signed the last verified seal; the set-change heights seen) ‖ SHA3-256; replaced atomically; a bad checksum refuses to start |
| `DIR/staging.dat` | unverified heights being fetched; discarded at start |
| `DIR/chain.rolledback-<time>/` | a rolled-back chain directory, kept (F6) |

With the marker present, a store ahead of `consensus.dat` is expected and the validator starts catching
up instead of restoring; without it, the N2 refusals hold.

### Tests (N4)

| Test | What |
|---|---|
| `next_net_catchup` | F18: 300 blocks built in process, the three validators go on mining; a fresh follower syncs from genesis from the three; at the end its tip and state root equal each validator's |
| `next_net_catchup_behind` | K = 10, W = 20 ([14]); validator 2's chain removed, 0 and 1 go on past 124; validator 2 starts from genesis, catches up by block files (most heights through the hash chain to every tenth seal) and joins; with validator 0 stopped, 1 and 2 still decide (2 votes); same tip and state root |
| `next_net_catchup_resume` | a 600-block chain; validator 2 from genesis with small requests is killed (SIGKILL) mid-sync; on restart it resumes from its store (it does not apply the earlier heights again), completes and joins |
| `next_net_catchup_badpeer` | a proxy in front of validator 0's block-file port corrupts chunks: a header (hash chain), a seal's signature (certificate), a divisor (mathematics); in each case a fresh follower that asks the proxy first drops it and completes from the others with the validators' state root |
| `next_net_catchup_rollback` | a follower's store gets two blocks sealed locally, certified by nobody; the validators go on; on restart the follower finds the common height, verifies the certified chain, rolls back its blocks (kept in `chain.rolledback-*`) and follows the validators' chain |
| `next_net_catchup_fault` | the same three keys certify two chains (one built in process from genesis with another miner); a follower holding one meets the validators' other: no rollback, height and tip unchanged, `safety_fault` in status, the fault logged, catch-up halted, the evidence file holds both chains' blocks and seals |
| `next_net_catchup_maximal` | the largest valid height: 1,000 ranges of 1,024 composites with 32-byte divisors (33.9 MB, twice [72]) fits a block-file frame (limit 96 MB), not a validator link; through a socket it arrives intact |
| `next_net_follow` | a follower syncs, follows, and the reference miner mining only through the follower's public port gets blocks decided by the validators; its submissions were forwarded and accepted; the follower ends on the validators' tip and state root |
| `next_net_catchup_setchange` | K = 10, W = 20, notice 5; during the chain built in process validators 0 and 1 vote validator 2 out; a follower from genesis syncs across the change (each seal checked against the set active at its height, the new set from the state) and ends with the two-validator set, the validators' tip and state root |
| `next_net_catchup_speed` | 3,000 blocks built in process; a follower and a validator from genesis; heights per second and RSS (below) |

### Choices made in N4 (proposals, for review)

1. **The seal** replaces the provisional "certificates of the height" in a chunk: a certificate signs a
   value, not a header, so the closing prime and the embedded previous certificate must travel with it.
2. **One frame per height on block files,** with a limit derived from the parameters (96 MB at the starting
   values), rather than a height split over frames: the receiver holds the whole block either way.
3. **Proposer-skip counters start at zero** after a catch-up (`Node::join`): they are derived from every
   certificate since genesis, which a catch-up does not carry. Only who proposes is affected; they agree
   again once each validator has signed or proposed.
4. **Rollback rebuilds the store** (uncertified blocks only; a conflict with certified local blocks is a
   safety fault that halts with evidence) in a new `chain/` from the old one up to the common height (each height
   checked again) and keeps the old directory, instead of truncating files in place.
5. **A follower takes the open block's accepted frontier from its upstream** (not certified data); it keeps
   no seals and serves no block files.
6. **No new parameter**: [74] and [76]–[79] also limit block-file clients; sizes and timeouts are local.

### Measured: catch-up speed (this host, one core shared with the live v1 validator, load 2.5, 2026-11-30)

`next_net_catchup_speed`: 3,000 blocks (small numbers, about two decisions each), the starting retention
(W = K = 1,000, so 1,002 heights carry a seal: 1,000 of the window and two checkpoints), three validators
serving; validator 0's chain directory 70 MB (blocks 1.6 MB, certificates 13.5 MB, seals 56 MB: the seal
file is compacted only past twice the kept heights plus 1,000, and a seal with a 3-signature certificate,
the embedded previous certificate and the closing prime with its key is about 19 KB).

| | time | heights/s | applying | transferred | peak RSS |
|---|---|---|---|---|---|
| follower from genesis | 45.6 s | 66 | 41.2 s | 24 chunks, 19.9 MB | 21.7 MB |
| validator from genesis (chain removed, keys kept), to joining consensus | 45.8 s | 65 | 37.1 s | | 47.0 MB |

Per height: the dry run and the apply (with the Store's fsync) about 8–14 ms, a seal check about 2 ms (two
ML-DSA verifications). Before N4 made dry runs journal the divisor map instead of copying it on the first
write, the same sync ran at 12 and 17 heights/s, slower with every height (the map grows with the
frontier). Applying still grows slowly with height (about 3 ms per height at 500, 14 ms at 3,000 in
`prof` runs on this host); the rest of the growth is in the engine's dry-run savepoint (B3.8), not in
the catch-up. Followers in the other tests stayed at 10–25 MB.

## Index and query socket (T1a)

**Status: built and pushed** (T1a, 2026-12-01; first written as branch `t1a-index` during the N5 24-hour run,
when nothing could be compiled, and is built and tested after it). Plan: `t1-plan.md`. Code:
`next/validator/index.hpp`, `index.cpp`, `query_socket.cpp`; the query messages in
`next/include/primechain_next/query.hpp` and `next/src/query.cpp` (shared library, rule 3); the engine's
report in `engine.hpp` (`BalanceChange`, `lastChanges`). Tests: `next/tests/index_tests.cpp`
(`ctest -R next_index`) and `next_net_index`.

A follower with `index = true` keeps an **index** of the chain it follows and answers a **local query
socket**. A validator refuses `index = true` at startup (rule 7, F13: validators stay lean). The index is
derived, never state: it is rebuilt from the store, and a rebuild equals the incremental index byte for byte.

### Where the events come from

With `index = true` the follower's engine runs with `Policy::report_changes` (a local setting, not in the
policy digest; no state, root or encoding changes). For the height it has just applied (its ring batch,
then its block) the engine reports every balance change, in the order applied, as `lastRingOutcomes` does
for ring outcomes:

| Kind | Where | Reference |
|---|---|---|
| `ring-award` | each new ring prime of a row, to each address with a due (`AssetLedger::dues`: miner, payee, holders below, and the Fed fund for the tax and the share of 2 and 3; R11, R13) | none (the asset is the ring prime) |
| `ring-refund` | a valid reveal returns the deposit | the reveal (sha3 of its encoding) |
| `sent`, `received` | one each per output of a transfer | the transfer |
| `fee` | a transfer's fee, and a ring commit's fee (MinFee), on the sender | the transfer or commit |
| `ring-deposit` | a ring commit's deposit | the commit |
| `range-reward`, `prime-reward` | D8 | the accepted range `[start, end]`, the prime |
| `distribution` | D17, per asset of the fee pool, to the Fed fund (`AssetLedger::poolPayouts`, what `distributePool` then pays) | none |
| `fed-tax` | the Fed tax (parameter 92) on a main reward, to the Fed fund | none (the asset is the prime) |

**Causes (history labels, 2026-12-26).** Each change also carries a cause: what moved it, beyond the kind.
None for plain transfers and rewards. Otherwise one of: bank transactions by their kind (`bank-found`,
`bank-redeem`, `bank-settle`, `bank-reserve`, `bank-release`, `bank-rate`, `fed-borrow`, `fed-repay`,
`fx-trade`, `fx-fill`, `fx-dispute`, `bank-service`); `bank-deposit` (a transfer to a deposit address),
`reserve-share`, `reserve-top-up`, `redemption-overdue`, `fed-loan-default`, `fed-loan-closed`, `fx-paid`
(a filled trade released to the bank), `fx-refund` (an unfilled trade back to the customer); notes
(`note-issue`, `note-endorse`, `note-pay`, `note-claim`, `note-bid`, `note-auction`, `account-lien`);
puzzles (`puzzle-commit`, `puzzle-reveal`, `puzzle-fund`, `puzzle-close`, `puzzle-refund`, `puzzle-prize`);
cash (`cash-buy`, `cash-refresh`, `cash-redeem`, `cash-seal`, `cash-claim`, `cash-stamp`, `cash-claim-paid`,
`cash-rest`); `ring-income`. The codes are `MoneyCause` in `model.hpp`. The wallet's `history` and `tx`
print them as `sent (fx-trade)`; `--json` adds `"cause"`.

Deposits forfeited or expired go to the fee pool, which is no address: no event. With each change the
engine records the balance of its (asset, address) before the first change of the height. Before the index
writes a height, the events of each (asset, address) plus that balance must equal the ledger's balance
after the height (`owned`, awards included); **a mismatch is a bug and stops indexing loudly** (`INDEX
STOPPED` in the log, `index_stopped` in `status`): the follower keeps following and serving, and
`reindex` rebuilds the index once the bug is fixed.

### Files (`DIR/index/`)

Each file: a 16-byte header (8-byte magic, version 2 as 8 bytes little-endian), then frames. A follower
that finds files of another version builds the index again from its store when it starts (version 2,
2026-12-26: causes and the puzzle and cash items).
`length (4 bytes LE) ‖ payload ‖ the first 8 bytes of SHA3-256(magic ‖ payload)`.

| File | Magic | One frame per | Payload |
|---|---|---|---|
| `blocks.ix` | `PCNXIXBL` | height, from 1 (the genesis seeds included) | height, block hash, time (always 0 here), closing prime, provider (empty for the seeds), counts of ranges, transfers, governance items, ring commits, ring payees, ring reveals and ring blocks, the range span (flag, start, end), then the `[start, end)` offsets of the height's frames in `txs.ix`, `events.ix` and `ranges.ix` |
| `txs.ix` | `PCNXIXTX` | included item: transfers, governance items, ring commits, ring payees, notes, bank transactions, puzzle transactions, cash transactions (block order), then the reveals of the height's ring batch | item hash (sha3 of its canonical encoding, as SUBMISSION_RESULT names it), height, kind (1 transfer, 2 governance, 3 ring commit, 4 ring payee, 5 ring reveal, 6 note, 7 bank, 8 puzzle, 9 cash), position in its list; refused items also carry the follower's reason |
| `events.ix` | `PCNXIXEV` | balance change | height, address, asset (ring, q, index), sign and amount, kind (1 sent, 2 received, 3 fee, 4 range-reward, 5 prime-reward, 6 distribution, 7 ring-deposit, 8 ring-refund, 9 ring-award, 10 fed-tax), cause (a `MoneyCause` code, 0 none), reference (0 none, 1 item hash, 2 range start and end, 3 prime) |
| `ranges.ix` | `PCNXIXRG` | accepted range | accepted start, end, height, provider |
| `times.ix` | `PCNXIXTM` | (not derived) 16-byte records at 16 + 16 (h − 1): the unix time at which this follower applied height h, and the first 8 bytes of SHA3-256(magic ‖ h ‖ time); zero: unknown |

A height is written in the order txs, events, ranges, then its `blocks.ix` frame, so it is complete once
that frame is. Writes are not fsynced per height (the Store is; the index is derived). **Opening** checks
`blocks.ix` (consecutive heights, each starting where the previous one ended), cuts off an incomplete last
frame, and cuts the other files back to the end of the last complete height (an interrupted append);
anything else that does not check (a bad checksum, a gap, a file shorter than `blocks.ix` says) is
damage. **A damaged index is repaired, not rebuilt, at startup**: every file is cut back to the highest
height whose `blocks.ix` frame and the `txs.ix`, `events.ix` and `ranges.ix` frames it points to are complete
and check (a height is complete once its `blocks.ix` frame, written last, is). The index is then aligned
with the store (cut to the store's height, and below the first height whose block hash differs, which only
an interrupted rollback leaves) and **the missing heights are indexed again**: those after the store's
latest snapshot from the replay the store does on opening anyway (no extra replay), and a gap below the
snapshot (a new index, a large repair) by a replay from genesis on a scratch engine that indexes only the
missing heights, since the engine keeps no state of earlier heights to start from. A failure there stops
indexing, never the follower. On a rollback (F6) the index is cut back to the fork height.

**Blocks carry no time** (D9), so the time of a height is the follower's own clock when it applied it,
kept in `times.ix` outside the derived files: **local and approximate**, never chain data, different on
every follower. The query messages name it so (`local_time`, `from_local_time`, `to_local_time`,
`local_day`). A rebuild and a repair keep it (a height indexed again keeps its time); heights applied by a
rebuild or before the index existed have none (0). A follower that synced from genesis has its sync times,
not the mining times.

**Memory** (`index_memory_bytes` in `status`): per address the `events.ix` offsets of its events (8 bytes
each, plus the address), per item an 8-byte hash prefix and its offset, per range an offset, and the
`blocks.ix` offset of every 64th height. A block by hash is found by a scan of `blocks.ix`. The sorted
on-disk address index waits for the trigger in `t1-plan.md` (50 MB of offsets).

**Rebuild** (`reindex`; at startup only the missing heights, as above): every stored height is replayed from genesis on a scratch engine
in `DIR/index.rebuild/` (its own store, removed afterwards; the disk holds a second copy of the chain
meanwhile) and indexed exactly as the follower indexes; the four derived files are then renamed into
place. `reindex` takes the data directory's lock, so the follower must be stopped.

### The query socket

`DIR/query.sock`, mode 0660 (the follower's user and group), next to `control.sock`. N1 frames
(`wire-format.md`) of types 53–64, which every other side refuses from the header (rule 7): on the public
port that is a refused frame and a violation (N3), on a validator link the link is closed. Up to 16
clients; one request at a time per client (the next is answered once the previous answer is sent); a page
is 100 entries by default and at most 1,000; an answer above 4 MB is refused. Requests are answered in the
event loop after catch-up has applied the turn's heights, at most 8 per turn, so queries run between
block applications and catch-up keeps its `catchup_apply_ms` per turn. A frame that is not a request of
this socket (another network or version, an answer type, over 1,024 bytes) closes the connection; a
request that cannot be answered gets QUERY_REFUSED with the reason.

| Request | Answer |
|---|---|
| HISTORY (address, asset or all, from height, cursor, page) | events newest first, each with the balance in its asset just after it and, for a transfer's events, its memo (T1-0); `more` and the cursor of the next page (an `events.ix` offset, stable while blocks arrive). Balances start from the ledger at the tip (when the index is at the engine's height; else from the sum of the events) |
| ITEM (hash) | kind, height, position, the item's canonical encoding, a transfer's memo, and the events it caused; a pending transfer is unknown here |
| BLOCK (height or hash, full) | the summary (with its local time), and with `full` the stored block and ring batch |
| LATEST (count) | the last N summaries, newest first |
| REWARDS (address, from local time, to local time) | range-reward, prime-reward, distribution, ring-award and fed-tax totals per local day (unix day of the follower's apply time: approximate) and kind, and per kind; amounts summed over assets (each main-chain prime is its own asset) |
| POOL | the fee pool per asset, the epoch length in force, the last height that ended an epoch with its distribution events, the next one |
| FACTOR (n) | the factorization of n from chain records: the recorded divisor chain (n, d, height of the range), then the primes with exponents; refused below 2 and above the closing prime of the last indexed block |
| PRATT (p) | the full Pratt certificate of p from chain records: per prime, the witness from its block (2 is the base, 3 takes 2, the genesis seeds, D7) and the factorization of p − 1, recursively; **checked (`query::verifyPratt`) before it is sent**; refused for a composite |
| VALIDATORS | the active set (key ID, payout address), its digest, the epoch length and number, the proposals with votes on chain (votes, quorum) and the changes scheduled |
| QUERY_STATUS | the public STATUS body, plus index height, bytes, memory and why indexing stopped |

`status` adds `index_height`, `index_bytes`, `index_events`, `index_memory_bytes`, `index_ms` (time spent
indexing, for the catch-up slowdown), `index_rebuilds` (scratch replays), `index_replayed` (heights indexed
from the store's replay on opening), `index_stopped` and the query counters.

### Config key (T1a)

| Key | |
|---|---|
| `index` | `true` or `false` (default): keep the index and serve `query.sock`. Followers only; a validator's config with it is refused |

### Tests (T1a)

| Test | What |
|---|---|
| `next_index_codec` | the query messages round-trip; trailing bytes are refused; every type 53–64 is local only and refused from its header as the wrong side on validator links, the public port and block files (test 5, codec); a Pratt certificate checks, a wrong witness or a missing node does not |
| `next_index_rebuild` | tests 1 and 2: 2,000 blocks (bulk sends every 10 blocks, half with memos; a receiver paying back; epoch distributions to two validators every 50) indexed block by block; at every height the touched (asset, address) pairs, every 100 heights all of them, sum to the ledger; the rebuild equals the incremental files byte for byte; the queries against the engine (items with their memos and events, history pages with running balances, block by hash, latest, rewards, pool, validators, status, page limits) |
| `next_index_crash` | test 3: an append cut after each file and inside a frame, at many heights, reopens to exactly the files of the last complete height; a flipped byte is damage, a repairing open cuts it back to the height before it and indexing the heights above again gives the same bytes, as does a rebuild; a truncated index is the index of that height |
| `next_index_factor` | test 4: 400 blocks; every integer up to the frontier factors from chain records as by trial division; every Pratt certificate the follower builds checks under an independent verifier in the test; composites and integers above the frontier are refused |
| `next_net_index` | tests 1, 3 and 5 with processes: a validator refuses `index = true`; a follower indexes 40 blocks and follows the reference miner's; `query.sock` is 0660 and answers; a query type on the public port is refused and counted as a violation, on a validator link it closes the link; killed with SIGKILL while blocks arrive, restarted, its index comes back at its store's height; stopped, `reindex` gives the same bytes |

Test 2 over the chain and fuzz tests with rings (ring deposits, refunds, awards) needs a val1 pause, as
those tests do.

### Choices made in T1a (proposals, for review)

1. **Twelve type numbers for ten queries:** 53–62 are the requests, 63 QUERY_ANSWER carries the request's
   type and its answer, 64 QUERY_REFUSED the request's type and a reason. They are not `wire::Message`
   alternatives (no validator code sees them); a new side bit, `kLocalQuery`, puts them in the type table.
2. **Ring awards are reported when the row is recorded,** one event per address with a due, so an
   address's events sum to its balance with awards; ring awards are computed, never written (R13).
3. **The check is per height, on the pairs the height touches** (their balance before, from the engine,
   plus the events, against the ledger after). Keeping every address's running balance in memory would grow
   with every (prime, provider) pair.
4. **Times are local** (`times.ix`), since blocks have none; `REWARDS` per day uses them.
5. **A rebuild replays on a scratch engine with its own store** (the follower's engine cannot be replayed
   from genesis in place), so it needs the disk of a second copy of the chain while it runs.
6. **An index behind its store, or damaged, is repaired incrementally at startup**: cut back to its last
   consistent height, then the heights above the store's snapshot come from the store's own replay on
   opening; only a gap below the snapshot needs a replay from genesis on a scratch engine (the engine keeps
   no state of earlier heights: that replay is the price, the index writes are only the missing heights).

## Measured (this host, 2026-11-29)

See the N2 section of `next/README.md` for the test results, memory and CPU per process.

## Status file for a launch page (T1b)

**Status: built** (2026-12-05). Code: `next/validator/status_file.hpp`, `status_file.cpp`; tested in
`next_net_index`.

A follower with `index = true` and `status_json = PATH` writes a JSON file a web page can serve as it
is. It is replaced atomically (a temporary file, then rename; mode 0644): after new blocks at most every
5 seconds, and every 60 seconds without one (so "blocks in the last hour" falls if the chain stalls).
`status_json` without `index = true` is refused at startup.

Fields: `network`, `height`, `tip`, `time` (local apply time of the last block), `written`,
`index_height`, `frontier`, `accepted_frontier`, `last_prime` (`prime`, `height`, `provider`),
`blocks_last_hour`, `blocks_last_day`, `validators_active` (the set on chain), `validators_in_step`
(block peers whose height is within `catchup_gap` of the highest reported) and `block_peers`, `fee_pool`
(the largest 20 assets), `fee_pool_total`, `fee_pool_assets`, `units_issued` (range and prime
rewards so far: the main-chain units issued; ring awards are ring-asset units and not counted),
`top_miners_day` (5, by range and prime rewards, with primes and ranges), `syncing` (true until the
follower has caught up with its block peers), `version` (the build), `times` ("local, approximate").

How: the follower reads its own index, at most 2,000 heights per loop turn, from the start after each
(re)start; the first file appears once that reading has caught up (seconds for a young chain). The hour
and day windows use the follower's local apply times, like every time in the index. After a rollback of
uncertified blocks the reading starts again from the start.

**Sync times are left out of the windows.** A height applied while the follower catches up is stamped
with the time of that sync, not of its mining, so a fresh follower would count the whole chain as "the
last day". Heights applied in the current run at or below the height where it first caught up stay out
of `blocks_last_*` and `top_miners_day` (they still count in `units_issued` and `last_prime`). Heights
indexed in an earlier run keep their stored times. The windows hold at most 200,000 blocks and 400,000
rewards (the oldest are dropped beyond).

## Observer checkpoints (T1b)

**Status: built** (2026-12-05). Code: `next/include/primechain_next/checkpoint.hpp`,
`next/src/checkpoint.cpp` (shared: the format, signing payload and check), the follower's
`Daemon::checkpoint`; the explorer's `checkpoint` command. Tested in `next_net_index`. Plan:
`next-plan.md`, "Observers and recovery".

An **observer** is a follower run by a known, independent party with its own key. It never votes or
signs blocks; it checks every block (catch-up verifies each block and its seal) and signs what it checked.
No protocol change.

- **Key:** `primechain-next-validator observer-key --key FILE` makes a hybrid key (ML-DSA-87 + Ed448,
  as wallet keys) in a plain file, mode 0600 (the observer runs unattended, like a validator's consensus
  key), and prints its address and 24 backup words (`primechain-next-wallet restore --plain` recreates it).
- **Config (followers only; a validator refuses it):** `observer_key = FILE`, `checkpoint_every = N`
  (starting value 100 blocks; 1 to 1,000,000).
- **Checkpoint:** every N-th height the follower applies, one line appended to `DATA_DIR/checkpoints.log`
  (0644, fsynced; observers publish it):
  `checkpoint v1 NETWORK HEIGHT BLOCK_HASH STATE_ROOT TIME OBSERVER PUBLIC_KEY SIGNATURE`. The signature
  covers "primechain-next-checkpoint-v1", the network, height, block hash, state root and time (the
  observer's local clock when it signed: not chain data). A restart continues after the last height in
  the file (never signs a height twice); a torn last line (a crash mid-write) is cut off at startup. The latest checkpoint is also in `status.json` (`checkpoint`).
- **Checking:** `primechain-next-explorer checkpoint FILE... --query PATH --network ID` verifies every
  signature and the network, then compares each signed height with the asker's own follower: matches,
  differences, conflicts between observers (one height, two blocks), heights beyond the asker's index, and
  **the last height before any disagreement** (with the asker's chain; a height signed by only some
  observers counts if nobody disagreed): the "last good
  block" h* of a recovery. Exit 0 only when everything is clean.
- **Not yet:** collecting observers' files (each publishes its own, for example next to its status page),
  a registry of observer keys, the recovery statement. A rollback of uncertified blocks after a checkpoint
  was signed is not retracted in the log (the explorer then shows a difference, which is what it is).
