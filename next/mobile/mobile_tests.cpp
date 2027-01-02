// The phone core's tests (docs/phone-app.md). These run on the machine that builds them, x86 or
// aarch64 under emulation, and they are what must pass on a device before any screen exists.
//
// The property worth proving is not that the functions return something. It is that a phone and a
// laptop restored from the same 24 words arrive at the same address, that words survive whatever a
// person types, and that no buffer is ever overrun.
#include "pcnext_mobile.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "primechain_next/keys.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/parameters.hpp"
#include "primechain_next/wire.hpp"

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const std::string& what) {
    ++checks;
    if (ok) return;
    ++failures;
    std::printf("  FAIL: %s\n", what.c_str());
    const char* why = pcnext_last_error();
    if (why != nullptr && *why != '\0') std::printf("        last error: %s\n", why);
}

std::string addressOf(const std::uint8_t* seed) {
    char buf[PCNEXT_ADDRESS_CAP];
    if (pcnext_address_from_seed(seed, buf, sizeof buf) != PCNEXT_OK) return {};
    return buf;
}

}  // namespace

int main() {
    std::printf("mobile core tests\n");

    check(pcnext_abi_version() == PCNEXT_ABI_VERSION, "the ABI version is the one the header declares");
    check(pcnext_build() != nullptr && *pcnext_build() != '\0', "the build is named");
    check(pcnext_last_error() != nullptr, "the error string is never null");

    // A new wallet, and the words of it.
    std::uint8_t seed[PCNEXT_SEED_BYTES]{};
    check(pcnext_seed_new(seed) == PCNEXT_OK, "a new seed is made");
    bool all_zero = true;
    for (unsigned char b : seed)
        if (b != 0) all_zero = false;
    check(!all_zero, "the new seed is not all zero");

    char words[PCNEXT_WORDS_CAP];
    check(pcnext_seed_to_words(seed, words, sizeof words) == PCNEXT_OK, "the seed becomes words");
    int spaces = 0;
    for (const char* p = words; *p != '\0'; ++p)
        if (*p == ' ') ++spaces;
    check(spaces == 23, "there are 24 words");

    // The round trip: the words are the seed.
    std::uint8_t back[PCNEXT_SEED_BYTES]{};
    check(pcnext_words_to_seed(words, back) == PCNEXT_OK, "the words become a seed");
    check(std::memcmp(seed, back, sizeof seed) == 0, "the same seed comes back");

    // The same words on another machine give the same address. This is the whole point of the
    // core: the phone is not a second implementation of the wallet.
    const std::string phone = addressOf(seed);
    check(!phone.empty() && phone.rfind("pchy3_", 0) == 0, "the address is a hybrid address");
    check(pcnext_address_check(phone.c_str()) == PCNEXT_OK, "its own address passes the check");

    primechain::next::Seed desktop_seed{};
    std::memcpy(desktop_seed.data(), seed, desktop_seed.size());
    std::string error;
    const auto desktop_key = primechain::next::hybridKeyFromSeed(desktop_seed, error);
    check(desktop_key.has_value(), "the desktop path derives a key from the same seed");
    if (desktop_key) {
        const std::string desktop = primechain::next::addressOfKey(desktop_key->public_key);
        check(desktop == phone, "the phone and the desktop agree on the address");
    }

    // Deriving twice gives the same answer: nothing in here is random once the seed is fixed.
    check(addressOf(seed) == phone, "the address is the same the second time");

    // What a person types. Extra spaces, tabs, newlines and capitals are not mistakes.
    {
        std::string messy = "  ";
        std::string one = words;
        for (std::size_t i = 0; i < one.size(); ++i) {
            char c = one[i];
            if (c == ' ') {
                messy += (i % 3 == 0) ? "\n" : (i % 3 == 1) ? "\t " : "   ";
            } else {
                messy += (i % 5 == 0) ? static_cast<char>(c - 'a' + 'A') : c;
            }
        }
        messy += "\n";
        std::uint8_t typed[PCNEXT_SEED_BYTES]{};
        check(pcnext_words_to_seed(messy.c_str(), typed) == PCNEXT_OK, "messy words are accepted");
        check(std::memcmp(seed, typed, sizeof seed) == 0, "messy words give the same seed");
    }

    // Words that are wrong are refused, each with a reason, and nothing is written.
    {
        std::uint8_t out[PCNEXT_SEED_BYTES]{};
        std::memset(out, 0xAB, sizeof out);
        check(pcnext_words_to_seed("abandon abandon abandon", out) == PCNEXT_ERR_WORDS, "three words are refused");
        check(*pcnext_last_error() != '\0', "the refusal says why");
        check(out[0] == 0xAB, "a refused restore writes nothing");

        std::string wrong = words;
        wrong.replace(0, wrong.find(' '), "zzzznotaword");
        check(pcnext_words_to_seed(wrong.c_str(), out) == PCNEXT_ERR_WORDS, "an unknown word is refused");

        // The last word carries the checksum, so swapping two words is caught.
        std::vector<std::string> list;
        std::string w;
        for (const char* p = words;; ++p) {
            if (*p == ' ' || *p == '\0') {
                list.push_back(w);
                w.clear();
                if (*p == '\0') break;
            } else {
                w += *p;
            }
        }
        if (list.size() == 24 && list[0] != list[1]) {
            std::swap(list[0], list[1]);
            std::string swapped;
            for (const std::string& x : list) {
                if (!swapped.empty()) swapped += ' ';
                swapped += x;
            }
            check(pcnext_words_to_seed(swapped.c_str(), out) == PCNEXT_ERR_WORDS, "two swapped words are caught");
        }
    }

    // Addresses that are not ours.
    check(pcnext_address_check("") == PCNEXT_ERR_ADDRESS, "an empty address is refused");
    check(pcnext_address_check("pchy3_notvalidhex") == PCNEXT_ERR_ADDRESS, "a malformed address is refused");
    check(pcnext_address_check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2") == PCNEXT_ERR_ADDRESS,
          "somebody else's chain is refused");

    // Small buffers say so rather than overrunning. A guard byte proves nothing was written past
    // the end, which is the mistake that would cost somebody their coins through a phone.
    {
        char small[8];
        std::memset(small, 0x7E, sizeof small);
        check(pcnext_seed_to_words(seed, small, 4) == PCNEXT_ERR_ARG, "a small word buffer is refused");
        check(small[5] == 0x7E, "nothing was written past a refused buffer");
        check(pcnext_address_from_seed(seed, small, 4) == PCNEXT_ERR_ARG, "a small address buffer is refused");
        check(small[5] == 0x7E, "nothing was written past the refused address buffer");
        char exact[PCNEXT_ADDRESS_CAP];
        check(pcnext_address_from_seed(seed, exact, phone.size() + 1) == PCNEXT_OK, "an exactly-sized buffer is enough");
        check(std::string(exact) == phone, "and holds the whole address");
    }

    // Null pointers are answered, not crashed on.
    check(pcnext_seed_new(nullptr) == PCNEXT_ERR_ARG, "a null seed buffer is refused");
    check(pcnext_seed_to_words(nullptr, words, sizeof words) == PCNEXT_ERR_ARG, "a null seed is refused");
    check(pcnext_seed_to_words(seed, nullptr, 0) == PCNEXT_ERR_ARG, "a null word buffer is refused");
    check(pcnext_words_to_seed(nullptr, back) == PCNEXT_ERR_ARG, "null words are refused");
    check(pcnext_words_to_seed(words, nullptr) == PCNEXT_ERR_ARG, "a null seed out is refused");
    check(pcnext_address_from_seed(nullptr, words, sizeof words) == PCNEXT_ERR_ARG, "a null seed is refused for the address");
    check(pcnext_address_check(nullptr) == PCNEXT_ERR_ARG, "a null address is refused");

    // A success clears the reason, so an app cannot show a stale error.
    check(pcnext_seed_to_words(seed, words, sizeof words) == PCNEXT_OK, "a later success");
    check(*pcnext_last_error() == '\0', "a success clears the last error");

    // Wiping, which the app must do to every seed buffer it holds.
    pcnext_wipe(seed, sizeof seed);
    bool wiped = true;
    for (unsigned char b : seed)
        if (b != 0) wiped = false;
    check(wiped, "a wiped buffer is zero");
    pcnext_wipe(nullptr, 0);  // must not crash
    check(true, "wiping nothing is allowed");

    // Known answer: these 24 words must always give this address, on every machine and every
    // build. If this check ever fails, a restore somewhere has stopped finding its coins.
    {
        const char* known =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        std::uint8_t ks[PCNEXT_SEED_BYTES]{};
        if (pcnext_words_to_seed(known, ks) == PCNEXT_OK) {
            bool zero = true;
            for (unsigned char b : ks)
                if (b != 0) zero = false;
            check(zero, "the all-abandon phrase is the zero seed");
            // Pinned, not printed. A change in derivation must fail a test here rather than
            // quietly send somebody's restored wallet to an address with nothing in it.
            const std::string expected = "pchy3_c4d9b67cfa1646f96810c6d8b15f46a570b22bdd";
            const std::string got = addressOf(ks);
            std::printf("  the zero seed's address: %s\n", got.c_str());
            check(got == expected, "the zero seed's address is the one it has always been");
        } else {
            std::printf("  (the known phrase was refused: %s)\n", pcnext_last_error());
            check(false, "the known 24-word phrase is accepted");
        }
    }

    // ------------------------------------------------------------ paying
    //
    // The question a payment test has to answer is not "did it return something" but "are these
    // bytes a payment this chain would accept". So the frame is decoded back and its signature
    // checked, which is what a validator does with it.
    {
        std::uint8_t payer[PCNEXT_SEED_BYTES]{};
        check(pcnext_seed_new(payer) == PCNEXT_OK, "a payer seed");
        char payer_address[PCNEXT_ADDRESS_CAP];
        check(pcnext_address_from_seed(payer, payer_address, sizeof payer_address) == PCNEXT_OK, "the payer address");
        const std::string receiver = "pchy3_8e376d88d739fb09cdab94b8e60ce3121cada7a1";

        // Holdings as the gateway prints them: a prime each, about 0.95 P, in the smallest unit.
        std::vector<std::string> primes;
        for (int i = 0; i < 20; ++i) primes.push_back(std::to_string(40433 + i * 2));
        std::vector<pcnext_holding> held;
        for (const std::string& q : primes) held.push_back(pcnext_holding{0, q.c_str(), 0, "950000"});
        // One ring holding, which must not be spent while the main chain's coins are enough.
        const std::string ring_prime = "99991";
        held.push_back(pcnext_holding{1, ring_prime.c_str(), 2, "5000000"});

        // What it would spend, with no seed involved at all.
        char plan[4096];
        const int planned = pcnext_plan_payment(held.data(), held.size(), receiver.c_str(), "12000000", "10", 1, plan,
                                                sizeof plan);
        check(planned == PCNEXT_OK, "a payment is planned");
        const std::string plan_text = planned == PCNEXT_OK ? plan : "";
        check(plan_text.find("\"amount\":\"12000000\"") != std::string::npos, "the plan pays what was asked");
        check(plan_text.find("\"fee\":\"130\"") != std::string::npos, "the fee is the rate times thirteen pieces");
        check(plan_text.find(ring_prime) == std::string::npos, "the plan does not touch a ring holding");
        check(plan_text.find("\"ring\":0") != std::string::npos && plan_text.find("\"ring\":1") == std::string::npos,
              "each coin in the plan names its ring");

        // More than the main chain's 19 P: the ring coin pays the rest, in a version 2 transfer.
        check(pcnext_plan_payment(held.data(), held.size(), receiver.c_str(), "20000000", "10", 1, plan, sizeof plan) == PCNEXT_OK &&
                  std::string(plan).find("{\"ring\":1,\"asset\":\"99991\",\"index\":2,\"amount\":\"1000210\"}") != std::string::npos,
              "ring coins pay what the main chain's cannot: " + std::string(plan));
        {
            using namespace primechain::next;
            std::vector<std::uint8_t> f(32768);
            std::size_t n = 0;
            check(pcnext_sign_payment(payer, "pcnext-testnet-9", held.data(), held.size(), receiver.c_str(), "20000000", "10", 1, 0,
                                      nullptr, f.data(), f.size(), &n) == PCNEXT_OK, "the mixed payment is signed");
            const auto context = wire::makeContext("pcnext-testnet-9", wire::kPublicPort, defaultParameters());
            wire::Message message;
            std::string why;
            check(wire::decodeFrame(Bytes(f.begin(), f.begin() + n), context, message, why) == wire::Refusal::None, "it decodes: " + why);
            const Transfer* t = std::get_if<Transfer>(&message);
            check(t && t->version == kTransferVersionRings && t->inputs.size() == 21 && t->inputs.back().ring == 1 &&
                      t->inputs.back().index == 2,
                  "it carries the ring coin with its index");
            check(t && verifyWithKey(t->public_key, transferSigningPayload(*t), t->signature), "its signature verifies");
        }
        // Only the ring's coins: the app passes only those.
        check(pcnext_plan_payment(&held.back(), 1, receiver.c_str(), "1000000", "10", 1, plan, sizeof plan) == PCNEXT_OK &&
                  std::string(plan).find("\"fee_asset\":\"99991\",\"fee_ring\":1,\"fee_index\":2") != std::string::npos,
              "a payment from ring coins alone pays its fee in one: " + std::string(plan));

        // The same payment, signed and framed.
        std::vector<std::uint8_t> frame(16384);
        std::size_t frame_len = 0;
        const int signed_ok = pcnext_sign_payment(payer, "pcnext-testnet-9", held.data(), held.size(),
                                                  receiver.c_str(), "12000000", "10", 1, 0, nullptr, frame.data(),
                                                  frame.size(), &frame_len);
        check(signed_ok == PCNEXT_OK, "the payment is signed and framed");
        check(frame_len > 0 && frame_len <= frame.size(), "the frame has a length");

        if (signed_ok == PCNEXT_OK) {
            // Decode it the way a validator would, and check what it says.
            using namespace primechain::next;
            const auto context = wire::makeContext("pcnext-testnet-9", wire::kPublicPort, defaultParameters());
            wire::Message message;
            std::string why;
            const wire::Refusal refusal =
                wire::decodeFrame(Bytes(frame.begin(), frame.begin() + frame_len), context, message, why);
            check(refusal == wire::Refusal::None, "the frame decodes: " + why);
            const Transfer* t = std::get_if<Transfer>(&message);
            check(t != nullptr, "the frame carries a transfer");
            if (t != nullptr) {
                check(t->network_id == "pcnext-testnet-9", "the transfer names the network");
                check(t->sender == payer_address, "the sender is the seed's own address");
                check(t->nonce == 1, "the nonce is the one given");
                check(!t->public_key.empty(), "an unregistered key travels with the payment");
                check(t->memo.empty(), "no memo was asked for, so none is carried");

                Amount in, out_total;
                for (const auto& i : t->inputs) in = *in.add(i.amount);
                for (const auto& o : t->outputs) {
                    out_total = *out_total.add(o.amount);
                    check(o.receiver == receiver, "every output pays the receiver");
                }
                check(out_total == Amount(12000000), "the outputs pay the amount asked");
                check(in == *out_total.add(t->fee), "inputs equal outputs plus the fee");
                for (const auto& i : t->inputs) check(i.ring == 0, "every input is a main-chain prime");

                // The signature is the thing that makes it spendable: check it as a validator does.
                check(verifyWithKey(t->public_key, transferSigningPayload(*t), t->signature),
                      "the signature verifies against the payload");
                check(addressOfKey(t->public_key) == t->sender, "the key in it is the sender's key");

                // A tampered payload must not verify, or nothing above means anything.
                Transfer altered = *t;
                altered.nonce = 2;
                check(!verifyWithKey(altered.public_key, transferSigningPayload(altered), altered.signature),
                      "a changed nonce breaks the signature");
            }
        }

        // A registered key is not carried again.
        std::size_t len2 = 0;
        std::vector<std::uint8_t> frame2(16384);
        check(pcnext_sign_payment(payer, "pcnext-testnet-9", held.data(), held.size(), receiver.c_str(), "12000000",
                                  "10", 5, 1, "invoice 7", frame2.data(), frame2.size(), &len2) == PCNEXT_OK,
              "a payment from a registered key");
        check(len2 > 0 && len2 < frame_len, "without the key it is a smaller frame");

        // A buffer too small says how much is needed rather than writing past it.
        std::size_t needed = 0;
        std::uint8_t tiny[16];
        check(pcnext_sign_payment(payer, "pcnext-testnet-9", held.data(), held.size(), receiver.c_str(), "12000000",
                                  "10", 1, 0, nullptr, tiny, sizeof tiny, &needed) == PCNEXT_ERR_ARG,
              "a small frame buffer is refused");
        check(needed > sizeof tiny, "and it says how many bytes the payment needs");

        // Money that is not there.
        check(pcnext_plan_payment(held.data(), held.size(), receiver.c_str(), "999000000", "10", 1, plan,
                                  sizeof plan) == PCNEXT_ERR_FUNDS,
              "more than the holdings is refused");
        check(std::string(pcnext_last_error()).find("cover") != std::string::npos ||
                  std::string(pcnext_last_error()).find("holding") != std::string::npos,
              "and says the holdings are short");

        // Numbers that are not numbers, and an address from somewhere else.
        check(pcnext_plan_payment(held.data(), held.size(), receiver.c_str(), "12abc", "10", 1, plan, sizeof plan) ==
                  PCNEXT_ERR_NUMBER,
              "an amount that is not a number is refused");
        check(pcnext_plan_payment(held.data(), held.size(), receiver.c_str(), "0", "10", 1, plan, sizeof plan) ==
                  PCNEXT_ERR_NUMBER,
              "a zero amount is refused");
        check(pcnext_plan_payment(held.data(), held.size(), "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "12000000", "10", 1,
                                  plan, sizeof plan) == PCNEXT_ERR_ADDRESS,
              "another chain's address is refused");
        check(pcnext_plan_payment(nullptr, 0, receiver.c_str(), "12000000", "10", 1, plan, sizeof plan) ==
                  PCNEXT_ERR_FUNDS,
              "no holdings at all is refused");
        pcnext_wipe(payer, sizeof payer);
    }

    std::printf("mobile core: %s (%d checks)\n", failures == 0 ? "PASS" : "FAIL", checks);
    return failures == 0 ? 0 : 1;
}
