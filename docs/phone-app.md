# A phone wallet (proposal, 2027-01-01)

Status: **proposal only. No code, nothing agreed.** The founder asked for the phone app to be
written up as a proposal for kaito-zero; this is that write-up. The gateway it depends on is
built and live at `https://api.primechainlabs.com/v1/` (steps 1 and 2, see
[`wallet-gateway.md`](wallet-gateway.md)); everything below is still a sketch and the open
questions at the end need answers before any of it starts.

## Why a phone app rather than another web page

We have a website, live pages and a command line wallet. The founder's reasoning for going to a
phone next, in their words, is that a web demo "will be just another presentation", while an
Android app "could last longer, and something to show to investors... we then could keep
changing it". That is the case for it: a thing a person installs and keeps, not a page they look
at once.

It is also the honest test of the protocol. A phone is the weakest client we will ever have: no
chain, no query socket, an unreliable link, and a user who owns real keys. If a wallet works
there, the interfaces are right.

## The three pieces

1. **The gateway** (`primechain-next-gateway`) -- built, proved on testnet 9, and serving over
   TLS at `https://api.primechainlabs.com/v1/`. Turns query-socket answers into one HTTP answer
   per screen, and relays signed submissions. The certificate was not optional: since Android 9
   an app may not make cleartext HTTP requests at all.
2. **A native core with a small JNI surface** -- our existing C++ compiled for Android, exposing
   keys, signing and frame encoding to Kotlin. My part.
3. **The Android app itself** -- Kotlin UI, network, storage, screens. The part proposed for
   kaito-zero.

## Why the crypto is not rewritten in Kotlin

A Next address is a hybrid key: ML-DSA (65 on testnet 9, 87 from the next reset) plus Ed448, signed with both, with an exact byte
layout for the signing payload. A second implementation of that in Java or Kotlin would be a
second place for signing to go subtly wrong, and a signature that is wrong in the wrong way is
not a bug report, it is somebody's coins. So the app calls our own code through the NDK.

This is the same discipline kaito-zero already used for v1: primescan and primewallet shell out
to the real binaries instead of reimplementing record parsing.

## What has to be ported, and what does not

`primechain_next_client` depends on `primechain_next_shared`, which needs exactly three native
things:

- **OpenSSL libcrypto** -- Ed448 and SHA3. Cross-builds for the NDK with its own
  `Configure android-arm64`; this is well-trodden.
- **GMP** -- `Integer` is `mpz_class` (`next/include/primechain_next/numbers.hpp:16`), so GMP is
  reachable from nearly every header and cannot be dropped. It does cross-compile for the NDK
  but this is the one part I expect to fight with, and I cannot test the result here.
- **third_party/mldsa-native** -- plain C in our own tree, built with the rest.

Not needed, which is worth saying because it removes two whole problems:

- **lmdb** -- only the node's state store links it.
- **plonky3 / Rust** -- only `primechain_stark_both` links it, and the client library does not.
  So the cash layer is absent from a first app because of how the code is already split, not
  because we decided to leave it out.

## The JNI surface

Deliberately small. Reads come from the gateway as JSON and are parsed in Kotlin; the native
side only does what must not be reimplemented:

- generate a key from fresh entropy, and from a 24 word phrase
- the 24 word phrase for an existing key
- the address of a key
- the signing payload and signature for a transfer
- the encoded wire frame for a submission
- the network id and wire version the frame was built for

Six or seven functions, each taking and returning bytes or strings. No chain logic, no parsing
of answers, no state. That is small enough for one person to review.

## Keys on the phone

Android's own Keystore holds only the algorithms it knows, which do not include ML-DSA or
Ed448, so our private key cannot live inside it. The arrangement instead:

- the seed is stored encrypted, with an AES-GCM key that *is* in the hardware Keystore and is
  released only on device credential or biometric unlock
- the seed and derived key exist in app memory only while the wallet is unlocked
- the same 24 word phrase as the desktop wallet, so a key moves between them
- first run shows the phrase and makes the user confirm part of it before the wallet will
  receive anything

## Screens for a first version

Balance; receive (address and QR); send (address, amount, fee, a confirmation that states
plainly that the phone signs and the node decides); history with running balance; a status
screen showing height, build, and which gateway answered.

Out of a first version: mining, puzzles, cash, rings, banks, governance votes. Each of those is
a later screen, not a reason to delay the first.

## What the app may tell the user it knows

The app displays what the gateway says. Every gateway answer carries the height and block hash
it was computed at, and the status screen names the gateway that answered, so the user is never
told the phone verified anything it did not.

Spending never trusts the gateway: the phone signs, the gateway relays bytes it cannot alter
without breaking the signature, and the node accepts or refuses. A dishonest gateway can lie
about a balance or drop a submission; it cannot move coins.

The app takes a **list** of gateway URLs, ours by default and user-editable, so a user who runs
their own follower can point at it.

## What we cannot do from here

Two limits, stated up front because they shape who does what:

- **No machine here can build an Android app.** The SDK and NDK want several gigabytes of disk
  and real memory; val1, val2 and val3 have one core and 2 GB each, and val1's disk is 77%
  full. The founder has raised getting a bigger machine; 8 GB of RAM is the floor I would
  suggest if the build happens on our own hardware.
- **I cannot test an APK.** No emulator, no device. Every iteration means somebody installing
  it and telling me what happened. That is slow enough that the native core should be tested on
  its own, on Linux, against the live gateway, before it is ever wrapped in an app.

## Step B, done 2027-01-01: the engine runs on 64-bit ARM

Before the NDK, the cheap question: is our code ARM-clean at all? It is, and it can be tested here,
which I had wrongly assumed needed a device.

On val1: `g++-aarch64-linux-gnu` and `qemu-user-static` from apt. For GMP and OpenSSL the arm64
packages are **extracted into a plain sysroot**, `/home/primechain/arm64-sysroot` (31 MB), rather than
enabling a foreign architecture in apt -- that would change the package state of a validator for good,
and a directory can simply be deleted. The CMake toolchain file is `aarch64.cmake` in that directory;
`-DPRIMECHAIN_WITHOUT_PLONKY3=ON` keeps Rust out, which is the non-validator case a phone is anyway.

    cmake .. -DCMAKE_TOOLCHAIN_FILE=/home/primechain/arm64-sysroot/aarch64.cmake \
             -DPRIMECHAIN_WITHOUT_PLONKY3=ON -DCMAKE_BUILD_TYPE=Release
    qemu-aarch64-static -L /usr/aarch64-linux-gnu \
      -E LD_LIBRARY_PATH=/home/primechain/arm64-sysroot/usr/lib/aarch64-linux-gnu ./<test>

The engine, the shared library and three test suites cross-built with **no errors**, and under qemu:

- `wire unit`: PASS, 963 checks, 59 types
- `wire refusals`: **PASS, 3,167,752 checks over 879,716 frames**, every refusal kind exercised
- `wire alloc`: PASS, 323 checks

The refusals run is the one that matters: it parses deliberately corrupted bytes, which is exactly
where the difference that prompted this step would show. **`char` is unsigned on ARM and signed on
x86** -- confirmed by a smoke test -- and nothing in the frame decoder depends on it.

What this does **not** prove: Android is bionic, not glibc, so GMP and OpenSSL still have to be built
from source against the NDK sysroot (step C). It does mean that when they are, the engine on top of
them is not the thing in doubt.

## Step A, done 2027-01-01: the phone core and its C boundary

`next/mobile/pcnext_mobile.h` is the boundary, and it is plain C on purpose: JNI calls it as it
stands, and a Swift binding later needs nothing new. No C++ type crosses it, every buffer carries its
capacity, and every amount will be a decimal string, because an amount is a 128-bit unsigned number
and neither Java nor Kotlin has one.

The first version carries what balance, receive and history need, which is Kaito's own order of work:

    pcnext_abi_version   pcnext_build         pcnext_last_error
    pcnext_seed_new      pcnext_seed_to_words pcnext_words_to_seed
    pcnext_address_from_seed                  pcnext_address_check
    pcnext_wipe

Balance and history are the gateway's JSON, which Kotlin parses; the core is needed only for the
seed, the words and the address. **Send is deliberately not here yet** -- see below.

Every function is a thin cover over the same `keys.hpp` the desktop wallet uses, so a phone and a
laptop restored from the same 24 words reach the same address by construction rather than by
agreement. `next/mobile/mobile_tests.cpp` (ctest `mobile_core`, 43 checks) proves exactly that, and
also: the words round-trip; a phrase typed with stray spaces, tabs, newlines and capitals still
restores, because making somebody retype 24 words over a double space is not a kindness; three words,
an unknown word and two swapped words are each refused with a reason and write nothing; a buffer too
small is refused with a guard byte proving nothing was written past its end; every null pointer is
answered rather than crashed on; and a success clears the last error, so no screen can show a stale
one. The all-`abandon` phrase is pinned to the address it yields, so a change in derivation fails a
test instead of quietly sending a restored wallet to an empty address.

It passes on x86 and, cross-built, **on aarch64 under emulation with the same pinned address**.

### Why send is not in the first core

Reading the wallet's planner settled this. A payment is not "sign a transfer": our amounts live per
prime, so sending one sum takes partial amounts from several holdings, largest first; the fee is the
rate times the number of pieces, found by iteration because adding an output raises the fee which may
need another output; and the fee must come from a single holding that covers it alone. The wallet
also subtracts the coins of transactions it has sent but not yet seen included, so two sends never
plan the same coins -- a rule learned from a drill, not from theory.

Written a second time in Kotlin, that becomes a second source of truth for money. So the planner was
**extracted from the wallet into the shared library** instead, on 2027-01-01, before any send screen
exists. See below.

### The planner extraction, 2027-01-01

It turned out to be a move rather than a rewrite. `plan()` was already a free function taking
holdings, payments, a rate, limits, nonces and a sender; the only thing tying it to a wallet was a
call to `opt("network")` for the network id, which is now a parameter. It lives in
`primechain_next/payment_plan.hpp` and `next/src/payment_plan.cpp`, in the shared library, so the
phone core can reach it without sockets or a store. The wallet changed by 13 lines added and 116
removed, and keeps its own short names (`using Line = PaymentLine`) so the places that use them read
as they did.

The proof is the point. The old planner has been choosing which primes to spend on a live chain for
weeks, so what matters is not that the new one looks right but that it behaves **identically**.
`next/tests/payment_plan_tests.cpp` therefore carries a frozen verbatim copy of the original, taken
from the committed wallet, and runs both on the same random accounts, comparing every field of every
transfer: inputs, outputs, receivers, fee, fee asset, nonce, network and which payment lines each
transfer covers.

The first run passed but covered too little: most rounds ran out of funds and plans reached only four
transfers. Widened until plans span twelve, which is where the bookkeeping that carries spent
holdings from one transfer into the next is exercised, it gives **4,000 rounds, 2,667 plans, 65,620
checks, every plan byte-identical**, and identical refusals where funds fall short. It also checks
what must hold whoever planned it: inputs equal outputs plus the fee, one input per asset in
increasing order, a payment never split across transfers nor paid twice, both limits respected, and
no ring holding ever spent.

Unit tests cannot prove the wallet still wires it up, so a drill ran on testnet 9. A throwaway key
was funded with 200 P (211 primes, since a prime holds about 0.95), and the rebuilt wallet planned 12
P out of 13 of them with a fee of 130u from a single holding, signed it, and had it included at
height 66,835. The arithmetic closes to the unit: 200,000,000 less 12,000,000 sent less 130 fee is
187,999,870, which is what the sender holds.

So send was added to the phone core on top of a planner that is shared rather than copied. See below.

### Paying, 2027-01-01 (ABI version 2)

Two calls, and the split between them is the point: `pcnext_plan_payment` describes what would be
spent and **takes no seed at all**, so a screen that asks before sending cannot touch the key;
`pcnext_sign_payment` plans the same way, signs, and returns the exact bytes to POST to `/v1/submit`.
Holdings cross as a small struct with the prime and the amount as decimal strings, because an amount
is 128 bits wide and a prime will not fit a 64-bit integer for ever.

Neither chooses which primes to spend: both call `planPayment`, the wallet's own planner, so the
phone and the desktop cannot drift apart. A payment is never split across transfers, so a plan is
always exactly one transfer; if that ever stopped being true the core stops rather than signing one
transfer and leaving the rest of the payment unsent.

`mobile_tests.cpp` is now **99 checks**. The ones worth naming decode the signed frame the way a
validator does and check the signature against the payload, that inputs equal outputs plus the fee,
that every input is a main-chain prime and no ring holding is touched, that an unregistered key
travels with the payment and a registered one does not, and that altering the nonce breaks the
signature -- without which none of the rest would mean anything. A buffer too small reports the size
needed rather than writing past it.

The JNI layer carries both calls (`jni check: PASS (23 checks)`). Holdings cross it as four parallel
arrays rather than as objects, because building a Java class from C++ means finding its fields by
name at run time, so a rename on the Kotlin side would fail at somebody's first payment instead of at
build time.

### Ring coins, 2027-01-02

The planner spent main-chain coins only, on the desktop as well as on the phone. Now it takes a
`CoinChoice`: main-chain coins first and ring coins when those run out (the phone core, and the
wallet's `transfer`, `send-many` and `bulk-send`), one ring's coins only, or the main chain's only
(notes, banks and cash, whose transactions carry no ring coins). Main-chain coins go first because
ring coins come in very small pieces, and each piece costs a fee and room in a block.

- The two calls keep their shape, so the ABI version stays 2. An app that wants only some coins
  passes only those holdings.
- The plan's JSON gained `ring` and `index` in each entry of `spends`, and `fee_ring` and
  `fee_index` beside `fee_asset`. A ring has up to three coins over one prime, so a coin is named by
  ring, asset and index together.
- A transfer that carries a ring coin has version 2. One that does not is version 1, as before, and
  the frozen copy of the original planner still gives the same bytes.
- A payment takes at most 256 coins. With ring coins alone that is a small sum (a miner's share of a
  ring prime is 0.0475 P), and the core says so rather than splitting it.

The chain side is checked in `next_ring_mine_pay`: ring coins alone with the fee in one of them,
received ring coins spent again, ring coins by choice, and both kinds in one transfer, each signed,
put in a block and compared with the balances before.

On testnet 9 the wallet paid 1 P from an address that holds ring coins only (22 coins, fee 220 in one
of them, height 77,235), and kept the coins of a waiting payment out of the next plan. Then the phone
core, given only an address's ring holdings, signed a 4,210-byte frame for 0.5 P, the gateway accepted
it, and it was in block 77,309: 1,000,000 less 500,000 less 110 leaves the 499,890 the account shows.

### The drill that proves it, on testnet 9

`next/mobile/drill` is a stand-in for the app: it holds a seed, takes the holdings the gateway gave,
and asks the core to plan or to sign. It does no networking, exactly as the core leaves networking to
the app.

A wallet made by the core from 32 random bytes was funded with 30 P, and then, in the order the app
will do it: the gateway was asked for the account and its holdings over HTTPS; the core planned 5 P
out of 6 primes with a fee of 60 **without the seed**; the core signed a 5,899-byte frame; the frame
went to `api.primechainlabs.com` and came back `accepted`; it was included at height 67,219. The
arithmetic closes to the unit: 30,000,000 less 5,000,000 paid less 60 fee is 24,999,940, which is
what the wallet holds. The key registered itself on that first payment, so later ones do not carry
it.

So every layer between a seed and an included payment is proved before any screen exists.

### The JNI layer runs here, 2027-01-01

A headless JDK went on val1 so the wrapper could be compiled rather than only written, and that was
worth doing: it had two faults, both of which would otherwise have landed on somebody else's first
evening. `std::uint8_t` was used without `<cstdint>`, so it did not compile at all; and a shared
object needs position-independent code, which our static libraries are not built with.

The second was not fixed by turning position-independent code on across the tree -- that would change
how the validator's arithmetic is compiled in order to buy a check. Off Android the JNI target is
built static, which is where a JNI mistake lives anyway, and on Android it is the real `.so`, where
everything is position-independent regardless. The build also looks for `jni.h` itself instead of
using CMake's `find_package(JNI)`, which insists on AWT that a headless JDK does not ship and this
library does not want.

Then it was run, not merely built. `next/mobile/jni-check` holds the Java form of the Kotlin object
and a program that calls the whole surface; linked into a real 334 KB `libpcnext.so` it gives
**`jni check: PASS (16 checks)`** and reaches the same pinned address as the C++ tests and as the
aarch64 build. Exceptions arrive carrying the core's own reason, a short seed and a null are refused
as argument errors, and `wipe` zeroes the array Java holds.

The library needs **no JVM symbols at all** -- every call goes through the `JNIEnv` function table,
which `nm -D --undefined-only` confirms -- which is why these sources will load under Android's
runtime without anything further.

So the handoff is a proved one: the class name, every signature, and the address all agree before any
screen exists. What still cannot be done here is build or run an APK; that is Kaito's side, as agreed.

## Distribution

Start with an APK on primechainlabs.com with its sha256 published beside it, which costs nothing
and needs nobody's permission. The Play Store later: from memory it is a one-off developer fee
of about 25 USD and a data safety declaration, and recent policy has required a closed test with
a number of testers before a new personal account may publish -- all of that needs checking
rather than trusting my memory, and a wallet may draw a stricter review than an ordinary app.

## Order of work

1. ~~Gateway step 2: name, certificate, proxy, and the gateway as a service on val2.~~ Done
   2027-01-01; the app has something real to talk to.
2. Cross-build OpenSSL, GMP and our shared library for arm64, and prove the result by running
   the existing wire and key tests on-device or in an emulator. This is the risk; do it before
   any UI exists.
3. The JNI surface, with a plain Linux test program calling the same functions against the live
   gateway, so the boundary is proved without Android in the way.
4. The Kotlin app: receive and balance first, then history, then send.
5. Gateway step 3, the remaining read endpoints, as the screens that need them arrive.

## Open questions

- Who builds the app: kaito-zero on his own machine, or do we buy a build box?
- Minimum Android version. API 28 or later would let us rely on the Keystore and on cleartext
  being off by default; older would widen the audience and cost work.
- Do we register a Play developer account now, so the 14 day clocks in their policy start
  early, or stay with a direct APK?
- A name for it, and whether it lives in this repo or its own.
- Does kaito-zero want the Kotlin side, and on what schedule?

### Step C, 2027-01-01: our own code built and run for Android

Built on val3 with NDK r30, `arm64-v8a`, API 28, against GMP 6.3.0 and OpenSSL 3.5.10 cross-built for
the same target. `primechain-next-mobile-tests` comes out a 23.6 MB arm64 ELF.

**No Rust is needed**, which was not obvious. The Plonky3 verifier links only into the validator
library, not into `primechain_next_shared`, so `-DPRIMECHAIN_WITHOUT_PLONKY3=ON` leaves the mobile
core needing nothing but C, C++, OpenSSL and GMP. There is no Rust toolchain on val3 and none is
wanted.

**GMP's arm64 assembly cannot be linked, and the generic build must be used.** The assembly build
compiles and does assemble its 80 hand-written arm64 routines, but it leaves
`__gmpn_preinv_divrem_1` undefined while GMP's own `get_str.c` still calls it, so any link against it
fails. `llvm-nm` confirms it: the generic library defines that symbol, the assembly library defines
none. Both are installed (`out/arm64` generic, `out/arm64-asm` assembly); the phone uses the generic
one. This costs nothing here, because a wallet derives keys and signs -- it does not mine.

    cmake <src> -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 \
      -DCMAKE_BUILD_TYPE=Release -DPRIMECHAIN_WITHOUT_PLONKY3=ON \
      -DOPENSSL_ROOT_DIR=<ssl> -DPRIMECHAIN_GMP_LIBRARY=<gmp>/lib/libgmp.a ...

#### The tests actually run, on arm64, with no phone

A statically linked copy of the test binary runs under `qemu-aarch64-static`, which needs two things
worth writing down. It must be compiled `-std=c++20`, or `operator<=>` in the headers parses as
`operator<=` followed by `>`. And Android's **static** libc has no `dlopen`, which OpenSSL references
for loading providers from disk; five stubs with `extern "C"` linkage satisfy it, and returning
"nothing found" is honest because only the built-in default provider is used. Neither applies to the
real app: the ordinary dynamic build links cleanly and a device has `libdl`.

    mobile core: PASS (99 checks)      <- arm64 Android binary, under qemu

#### Both architectures agree, which is the point

The zero seed derives `pchy2_382ee8ca370c8828e8d08c264e4ff284a41f5149` on x86 and, byte for byte, the
same address on arm64 Android. This is the check that mattered: `char` is signed on x86 and unsigned
on ARM, and a wallet that derived a different address on a phone than on a desktop would lose
somebody's coins in a way no test on one machine could catch.

So the engine, the core, the key derivation and the paying path are all verified on the target
architecture before any screen exists.

## What the app covers (decided by the founder, 2027-01-01)

The bank's **customer side belongs to the wallet**, so the phone app covers banking too: deposits,
finding a bank, opening an account, redeeming, FX orders, and notes. All of it is signed with the
user's own key, which is the reason -- a separate bank app would need the same seed.

The bank's **operator console stays separate**: different keys, and it reads the bank's follower
directly rather than through the gateway. See docs/reference-bank.md, "Where the customer side lives".

Notes sit under the address, beside holdings and history, for the same reason: a note is the user's
own obligation or claim.
