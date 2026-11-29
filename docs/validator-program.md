# The validator program (A3.2 N2, 2026-11-29)

**Status: built for review** (branch `a3.2-n2`). Code: `next/validator/` (`main.cpp`, `config.cpp`,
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

Public traffic (miners, wallets) will have its own port and queues (N3, F13); nothing on these
links is shared with it.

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

So that three processes can decide blocks before the public port exists (N3), `dev_miner = on` makes
the validator mine in process with its `miner.key`: every `dev_miner_period_ms` it builds the next
range (up to `dev_miner_chunk` composites, divisors by trial division) or, once the gap is covered,
the closing prime with a Pratt witness, from its own engine's view, hands it to its own node, and
relays it to its peers (submissions are allowed on validator links). It handles small numbers only.
It is refused unless the network ID starts with `test-`. The reference miner (a separate program,
rule 3) replaces it for anything else.

## Measured (this host, 2026-11-29)

See the N2 section of `next/README.md` for the test results, memory and CPU per process.
