// The phone core's C boundary (docs/phone-app.md). Plain C on purpose: JNI can call it as it
// stands, and a Swift binding later needs nothing new. No C++ type crosses this line, every
// buffer carries its capacity, and every amount is a decimal string, because an amount is a
// 128-bit unsigned number and neither Java nor Kotlin has one.
//
// What the caller owes: the seed is the wallet. Keep it encrypted at rest under a hardware-backed
// key, pass it in only for the moment of a call, and wipe the buffer with pcnext_wipe afterwards.
// Nothing here writes a file, opens a socket or logs; the app does the network and the storage.
#ifndef PCNEXT_MOBILE_H
#define PCNEXT_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// This boundary's version. It rises when a function changes shape, so an app built against an
// older core refuses to run rather than misreading a struct.
#define PCNEXT_ABI_VERSION 2

#define PCNEXT_OK 0
#define PCNEXT_ERR_ARG 1     // a null pointer, or a buffer too small (cap says how small)
#define PCNEXT_ERR_WORDS 2   // not 24 words, an unknown word, or the checksum fails
#define PCNEXT_ERR_RANDOM 3  // the system refused randomness; do not carry on
#define PCNEXT_ERR_KEY 4     // the seed did not yield a key (should not happen)
#define PCNEXT_ERR_ADDRESS 5 // not an address of this chain
#define PCNEXT_ERR_NUMBER 6  // an amount or a prime that is not a number this chain can hold
#define PCNEXT_ERR_FUNDS 7   // the holdings do not cover the payment and its fee (last_error says)
#define PCNEXT_ERR_FRAME 8   // the signed payment could not be framed for sending

#define PCNEXT_SEED_BYTES 32
#define PCNEXT_WORDS_CAP 256    // 24 words and their spaces, with room to spare
#define PCNEXT_ADDRESS_CAP 64   // "pchy3_" and 40 hex characters, with room to spare

int pcnext_abi_version(void);

// The build this core was compiled from, for an about screen and for bug reports.
const char* pcnext_build(void);

// Why the last call on this thread failed, in plain words. Never null; empty after a success.
// Valid until the next call on the same thread.
const char* pcnext_last_error(void);

// A new wallet: 32 random bytes from the system. PCNEXT_ERR_RANDOM means no wallet was made.
int pcnext_seed_new(uint8_t* seed);

// The 24 backup words of a seed, space separated, written into out (cap >= PCNEXT_WORDS_CAP).
int pcnext_seed_to_words(const uint8_t* seed, char* out, size_t cap);

// The seed of 24 words. Words may be separated by any run of spaces, tabs or newlines, and are
// matched in lower case, so a restore screen need not tidy what was typed.
int pcnext_words_to_seed(const char* words, uint8_t* seed);

// The address of a seed (cap >= PCNEXT_ADDRESS_CAP). This derives the key, which takes a few
// milliseconds, so call it off the main thread and keep the answer.
int pcnext_address_from_seed(const uint8_t* seed, char* out, size_t cap);

// PCNEXT_OK if this is an address a person can be paid at, so a send screen can say so before
// anything is signed.
int pcnext_address_check(const char* address);

// Zero a buffer in a way the compiler may not remove. Use it on every seed and word buffer.
void pcnext_wipe(void* p, size_t n);

// ---------------------------------------------------------------- paying

// One prime the account holds, as the gateway's holdings page gives it. The asset and the amount
// are decimal strings: a prime does not fit a 64-bit integer for ever, and an amount is a 128-bit
// unsigned number, which neither Java nor Kotlin has.
typedef struct {
    uint64_t ring;        // 0 is the main chain, N is ring N
    const char* asset;    // the prime, in decimal
    uint32_t index;
    const char* amount;   // the amount held, in the smallest unit, in decimal
} pcnext_holding;

// Why a payment needs planning at all: an amount lives per prime, so paying one sum takes partial
// amounts from several primes, and the fee is charged in one of them. The app does not choose; this
// calls the same planner the desktop wallet calls, so the two cannot drift apart.
//
// `amount` and `piece_fee` are decimal, in the smallest unit; `piece_fee` is the account answer's
// piece_fee. `next_nonce` is that answer's next_nonce. A payment is never split across transfers,
// so a plan is always exactly one transfer.
//
// Main-chain coins are spent first, and ring coins only when those run out: ring coins come in very
// small pieces and every piece costs a fee. To let a person choose, pass only the holdings they want
// to spend: one ring's, or the main chain's. Each entry of the plan's "spends" names its coin by
// ring, asset and index.

// Describes what would be spent, as JSON, for a screen that asks before sending. Signs nothing and
// needs no seed, so a confirm screen never touches the key.
int pcnext_plan_payment(const pcnext_holding* holdings, size_t count, const char* to, const char* amount,
                        const char* piece_fee, uint64_t next_nonce, char* out, size_t cap);

// Plans, signs and frames the payment: `out` receives the exact bytes to POST to /v1/submit, and
// out_len how many. Pass key_registered from the account answer; when it is 0 the public key travels
// with the payment, which the chain needs until the key is known to it. `memo` may be null.
int pcnext_sign_payment(const uint8_t* seed, const char* network_id, const pcnext_holding* holdings, size_t count,
                        const char* to, const char* amount, const char* piece_fee, uint64_t next_nonce,
                        int key_registered, const char* memo, uint8_t* out, size_t cap, size_t* out_len);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // PCNEXT_MOBILE_H
