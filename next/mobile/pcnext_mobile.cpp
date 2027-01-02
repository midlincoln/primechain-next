// The phone core, behind the C boundary of pcnext_mobile.h. Every function is a thin cover over
// the same keys.hpp the desktop wallet uses, so a phone and a laptop restored from the same 24
// words arrive at the same address by construction, not by agreement.
#include "pcnext_mobile.h"

#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "primechain_next/keys.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/parameters.hpp"
#include "primechain_next/payment_plan.hpp"
#include "primechain_next/wire.hpp"

using primechain::next::Seed;

namespace {

// Per thread, so two screens failing at once cannot overwrite each other's reason.
thread_local std::string g_error;
thread_local int g_code = PCNEXT_OK;

int fail(int code, const std::string& why) {
    g_error = why;
    g_code = code;
    return code;
}

int ok() {
    g_error.clear();
    g_code = PCNEXT_OK;
    return PCNEXT_OK;
}

// Writes s into out, or says the buffer is too small and writes nothing.
int put(const std::string& s, char* out, size_t cap) {
    if (out == nullptr) return fail(PCNEXT_ERR_ARG, "no buffer given");
    if (s.size() + 1 > cap)
        return fail(PCNEXT_ERR_ARG, "the buffer holds " + std::to_string(cap) + " bytes, the answer needs " +
                                        std::to_string(s.size() + 1));
    std::memcpy(out, s.data(), s.size());
    out[s.size()] = '\0';
    return ok();
}

bool readSeed(const uint8_t* seed, Seed& out) {
    if (seed == nullptr) return false;
    std::memcpy(out.data(), seed, out.size());
    return true;
}

// A decimal string to an Amount. Digits only, in the smallest unit, which is what the gateway's
// JSON gives: a wallet must not read "12abc" as twelve, and an Amount is 128 bits, so no integer
// type available here could stand in for it. Overflow is caught, not wrapped.
bool decimalAmount(const char* text, primechain::next::Amount& out, const std::string& what) {
    if (text == nullptr || *text == '\0') {
        fail(PCNEXT_ERR_NUMBER, "no " + what + " given");
        return false;
    }
    primechain::next::Amount value;
    for (const char* p = text; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            fail(PCNEXT_ERR_NUMBER, "the " + what + " is not a number: " + text);
            return false;
        }
        const auto shifted = value.mul(10);
        if (!shifted) {
            fail(PCNEXT_ERR_NUMBER, "the " + what + " does not fit: " + text);
            return false;
        }
        const auto sum = shifted->add(primechain::next::Amount(static_cast<std::uint64_t>(*p - '0')));
        if (!sum) {
            fail(PCNEXT_ERR_NUMBER, "the " + what + " does not fit: " + text);
            return false;
        }
        value = *sum;
    }
    out = value;
    return true;
}

// The holdings the app passes, as the planner wants them, ring coins included: the planner decides
// what is spent first, and that decision belongs in one place.
bool readHoldings(const pcnext_holding* holdings, std::size_t count,
                  std::vector<primechain::next::wire::AccountHolding>& out) {
    if (holdings == nullptr && count != 0) {
        fail(PCNEXT_ERR_ARG, "no holdings given");
        return false;
    }
    for (std::size_t i = 0; i < count; ++i) {
        const pcnext_holding& h = holdings[i];
        const std::string where = "holding " + std::to_string(i);
        if (h.asset == nullptr) {
            fail(PCNEXT_ERR_ARG, where + " has no prime");
            return false;
        }
        for (const char* p = h.asset; *p != '\0'; ++p)
            if (*p < '0' || *p > '9') {
                fail(PCNEXT_ERR_NUMBER, where + " is not a prime: " + std::string(h.asset));
                return false;
            }
        if (*h.asset == '\0') {
            fail(PCNEXT_ERR_NUMBER, where + " has an empty prime");
            return false;
        }
        primechain::next::wire::AccountHolding a;
        a.ring = h.ring;
        a.index = h.index;
        a.asset = primechain::next::Integer(h.asset);
        if (!decimalAmount(h.amount, a.amount, "amount of " + where)) return false;
        out.push_back(a);
    }
    return true;
}

// Plans the one transfer that pays `to`. Shared by planning and signing, so the screen that asks
// and the bytes that go out can never describe different payments.
bool planOne(const pcnext_holding* holdings, std::size_t count, const char* to, const char* amount,
             const char* piece_fee, std::uint64_t next_nonce, const std::string& network_id,
             const primechain::next::Address& me, primechain::next::PlannedTransfer& out) {
    if (to == nullptr) {
        fail(PCNEXT_ERR_ARG, "no receiver given");
        return false;
    }
    if (!primechain::next::isUserAddress(to)) {
        fail(PCNEXT_ERR_ADDRESS, std::string("not an address of this chain: ") + to);
        return false;
    }
    primechain::next::Amount want, rate;
    if (!decimalAmount(amount, want, "amount")) return false;
    if (!decimalAmount(piece_fee, rate, "piece fee")) return false;
    if (want == primechain::next::Amount{}) {
        fail(PCNEXT_ERR_NUMBER, "the amount is zero");
        return false;
    }
    if (rate == primechain::next::Amount{}) rate = primechain::next::Amount(1);  // the floor the wallet uses
    std::vector<primechain::next::wire::AccountHolding> pool;
    if (!readHoldings(holdings, count, pool)) return false;

    std::string error;
    const std::vector<primechain::next::PaymentLine> lines{{to, want, 0}};
    const auto plan = primechain::next::planPayment(pool, lines, rate, 1000, 256, {next_nonce}, me, "", network_id,
                                                    error, 0, primechain::next::CoinChoice::mainThenRings());
    if (plan.empty()) {
        fail(PCNEXT_ERR_FUNDS, error.empty() ? "the holdings do not cover the payment and its fee" : error);
        return false;
    }
    if (plan.size() != 1) {
        // A payment is never split across transfers, so this should be unreachable. If it ever
        // happens, stop rather than sign one transfer and leave the rest of the payment unsent.
        fail(PCNEXT_ERR_FUNDS, "that payment would need " + std::to_string(plan.size()) + " transfers");
        return false;
    }
    out = plan.front();
    return true;
}

}  // namespace

extern "C" {

int pcnext_abi_version(void) { return PCNEXT_ABI_VERSION; }

const char* pcnext_build(void) {
#ifdef PRIMECHAIN_NEXT_BUILD
    return PRIMECHAIN_NEXT_BUILD;
#else
    return "unknown";
#endif
}

const char* pcnext_last_error(void) { return g_error.c_str(); }

int pcnext_seed_new(uint8_t* seed) {
    if (seed == nullptr) return fail(PCNEXT_ERR_ARG, "no buffer given");
    Seed s{};
    if (!primechain::next::randomSeed(s)) return fail(PCNEXT_ERR_RANDOM, "the system gave no randomness");
    std::memcpy(seed, s.data(), s.size());
    pcnext_wipe(s.data(), s.size());
    return ok();
}

int pcnext_seed_to_words(const uint8_t* seed, char* out, size_t cap) {
    Seed s{};
    if (!readSeed(seed, s)) return fail(PCNEXT_ERR_ARG, "no seed given");
    const std::vector<std::string> words = primechain::next::seedToWords(s);
    pcnext_wipe(s.data(), s.size());
    std::string joined;
    for (const std::string& w : words) {
        if (!joined.empty()) joined += ' ';
        joined += w;
    }
    return put(joined, out, cap);
}

int pcnext_words_to_seed(const char* words, uint8_t* seed) {
    if (words == nullptr) return fail(PCNEXT_ERR_ARG, "no words given");
    if (seed == nullptr) return fail(PCNEXT_ERR_ARG, "no buffer given");
    // Any run of blank space separates, and case is ignored, so a restore screen can pass on
    // exactly what was typed: a stray double space or a capital first letter is not an error
    // worth making somebody retype 24 words for.
    std::vector<std::string> list;
    std::istringstream in(words);
    std::string w;
    while (in >> w) {
        for (char& c : w)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        list.push_back(w);
    }
    Seed s{};
    std::string error;
    if (!primechain::next::wordsToSeed(list, s, error)) {
        pcnext_wipe(s.data(), s.size());
        return fail(PCNEXT_ERR_WORDS, error);
    }
    std::memcpy(seed, s.data(), s.size());
    pcnext_wipe(s.data(), s.size());
    return ok();
}

int pcnext_address_from_seed(const uint8_t* seed, char* out, size_t cap) {
    Seed s{};
    if (!readSeed(seed, s)) return fail(PCNEXT_ERR_ARG, "no seed given");
    std::string error;
    const auto key = primechain::next::hybridKeyFromSeed(s, error);
    pcnext_wipe(s.data(), s.size());
    if (!key) return fail(PCNEXT_ERR_KEY, error.empty() ? "the seed yielded no key" : error);
    const std::string address = primechain::next::addressOfKey(key->public_key);
    return put(address, out, cap);
}

int pcnext_address_check(const char* address) {
    if (address == nullptr) return fail(PCNEXT_ERR_ARG, "no address given");
    if (!primechain::next::isUserAddress(address)) return fail(PCNEXT_ERR_ADDRESS, "not an address of this chain");
    return ok();
}

int pcnext_plan_payment(const pcnext_holding* holdings, size_t count, const char* to, const char* amount,
                        const char* piece_fee, uint64_t next_nonce, char* out, size_t cap) {
    // No seed: a screen that asks before sending has no business with the key. The sender is a
    // placeholder, because nothing is signed and a plan does not depend on who is paying.
    primechain::next::PlannedTransfer p;
    if (!planOne(holdings, count, to, amount, piece_fee, next_nonce, "", "pchy3_0", p)) return g_code;

    primechain::next::Amount paid;
    for (const auto& o : p.t.outputs) paid = *paid.add(o.amount);
    std::string json = "{\"amount\":\"" + paid.str() + "\",\"fee\":\"" + p.t.fee.str() + "\",\"fee_asset\":\"" +
                       p.t.fee_asset.get_str() + "\",\"fee_ring\":" + std::to_string(p.t.fee_ring) +
                       ",\"fee_index\":" + std::to_string(p.t.fee_index) + ",\"nonce\":" + std::to_string(p.t.nonce) +
                       ",\"primes\":" + std::to_string(p.t.inputs.size()) +
                       ",\"outputs\":" + std::to_string(p.t.outputs.size()) + ",\"spends\":[";
    bool first = true;
    for (const auto& i : p.t.inputs) {
        if (!first) json += ",";
        first = false;
        json += "{\"ring\":" + std::to_string(i.ring) + ",\"asset\":\"" + i.asset.get_str() +
                "\",\"index\":" + std::to_string(i.index) + ",\"amount\":\"" + i.amount.str() + "\"}";
    }
    json += "]}";
    return put(json, out, cap);
}

int pcnext_sign_payment(const uint8_t* seed, const char* network_id, const pcnext_holding* holdings, size_t count,
                        const char* to, const char* amount, const char* piece_fee, uint64_t next_nonce,
                        int key_registered, const char* memo, uint8_t* out, size_t cap, size_t* out_len) {
    if (out_len == nullptr) return fail(PCNEXT_ERR_ARG, "no length out given");
    *out_len = 0;
    if (network_id == nullptr || *network_id == '\0') return fail(PCNEXT_ERR_ARG, "no network given");
    Seed s{};
    if (!readSeed(seed, s)) return fail(PCNEXT_ERR_ARG, "no seed given");
    std::string error;
    const auto key = primechain::next::hybridKeyFromSeed(s, error);
    pcnext_wipe(s.data(), s.size());
    if (!key) return fail(PCNEXT_ERR_KEY, error.empty() ? "the seed yielded no key" : error);
    const primechain::next::Address me = primechain::next::addressOfKey(key->public_key);

    primechain::next::PlannedTransfer p;
    if (!planOne(holdings, count, to, amount, piece_fee, next_nonce, network_id, me, p)) return g_code;
    if (memo != nullptr && *memo != '\0')
        p.t.memo = primechain::next::Bytes(memo, memo + std::strlen(memo));
    // Until the chain knows the key, every payment carries it: the engine looks keys up in finalized
    // state, so a second payment in the same block would otherwise be refused.
    if (key_registered == 0) p.t.public_key = key->public_key;

    const auto signature =
        primechain::next::signWithKey(key->secret_key, primechain::next::transferSigningPayload(p.t), error);
    if (!signature) return fail(PCNEXT_ERR_KEY, error.empty() ? "signing failed" : error);
    p.t.signature = *signature;

    primechain::next::Bytes frame;
    const auto context = primechain::next::wire::makeContext(network_id, primechain::next::wire::kPublicPort,
                                                             primechain::next::defaultParameters());
    if (!primechain::next::wire::encodeFrame(p.t, context, frame, error))
        return fail(PCNEXT_ERR_FRAME, error.empty() ? "the payment could not be framed" : error);
    if (out == nullptr || frame.size() > cap) {
        *out_len = frame.size();  // so the caller can ask again with a buffer that fits
        return fail(PCNEXT_ERR_ARG, "the buffer holds " + std::to_string(cap) + " bytes, the payment needs " +
                                        std::to_string(frame.size()));
    }
    std::memcpy(out, frame.data(), frame.size());
    *out_len = frame.size();
    return ok();
}

void pcnext_wipe(void* p, size_t n) {
    if (p == nullptr || n == 0) return;
    // Through a volatile pointer, so it is not optimised away as a dead store.
    volatile unsigned char* q = static_cast<volatile unsigned char*>(p);
    while (n-- > 0) *q++ = 0;
}

}  // extern "C"
