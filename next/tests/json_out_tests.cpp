// The JSON writers shared by the explorer and the gateway (next/clients/json_out.hpp).
//
// Until step 3 of the gateway these had no tests at all: they were checked only by running the
// explorer and reading the output. Two programs now depend on them, and the supply arithmetic -- what
// counts as newly issued and what merely moved -- is a claim about the chain's money that a dashboard
// will repeat to people. So the sums are checked against hand arithmetic on a built answer, and each
// writer is checked for the things a reader would actually rely on.
#include <cstdint>
#include <cstdio>
#include <string>

#include "../clients/json_out.hpp"

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const std::string& what) {
    ++checks;
    if (ok) return;
    ++failures;
    std::printf("  FAIL: %s\n", what.c_str());
}

// Is `needle` in `haystack`? Used to assert a field is present with the value expected, without
// pinning the whole string: the writers may gain fields and these tests should not break for that.
void has(const std::string& haystack, const std::string& needle) {
    check(haystack.find(needle) != std::string::npos, "expected " + needle);
}
void lacks(const std::string& haystack, const std::string& needle) {
    check(haystack.find(needle) == std::string::npos, "did not expect " + needle);
}

query::SupplyAnswer buildSupply() {
    query::SupplyAnswer a;
    a.height = 1000;
    a.fed_fund = Amount(7);
    a.fee_pool = Amount(11);
    // Newly issued on the main chain: block rewards (range and prime) plus the Fed tax.
    a.lines.push_back({query::EventKind::RangeReward, MoneyCause::None, 0, Amount(100), 2});
    a.lines.push_back({query::EventKind::PrimeReward, MoneyCause::None, 0, Amount(50), 1});
    a.lines.push_back({query::EventKind::FedTax, MoneyCause::None, 0, Amount(30), 3});
    // Ring awards are newly issued too, per ring.
    a.lines.push_back({query::EventKind::RingAward, MoneyCause::None, 1, Amount(200), 4});
    a.lines.push_back({query::EventKind::RingAward, MoneyCause::None, 2, Amount(300), 5});
    // Everything else only moves primes that exist already and must not be counted as issuance.
    a.lines.push_back({query::EventKind::Sent, MoneyCause::None, 0, Amount(9999), 9});
    a.lines.push_back({query::EventKind::Received, MoneyCause::None, 0, Amount(9999), 9});
    a.lines.push_back({query::EventKind::Fee, MoneyCause::None, 0, Amount(1), 1});
    // A ring award on a ring with no SupplyRing row still counts: issuance is read from the lines.
    query::SupplyRing r1;
    r1.number = 1;
    r1.degree = 2;
    r1.d = Integer("-15");
    r1.frontier = Integer("101");
    r1.shapes = {0, 5, 0, 0, 0, 0, 0, 2};  // inert 5, ramified3 2; the zeros must not be written
    r1.fed_held = Amount(13);
    a.rings.push_back(r1);
    query::SupplyCash c;
    c.series = 1;
    c.denomination = 100;
    c.stamp = true;
    c.outstanding = Amount(400);
    c.spent = 6;
    a.cash.push_back(c);
    return a;
}

void supplyChecks() {
    const auto a = buildSupply();
    const auto t = supplyTotals(a);
    // 100 + 50 = 150 block rewards, 30 Fed tax, so 180 issued on the main chain.
    check(t.rewards == Amount(150), "block rewards are the range and prime rewards");
    check(t.fed_tax == Amount(30), "fed tax");
    check(t.issued == Amount(180), "main-chain issuance is rewards plus Fed tax");
    check(t.ring_issued.at(1) == Amount(200), "ring 1 issuance");
    check(t.ring_issued.at(2) == Amount(300), "ring 2 issuance");
    check(t.rings_issued == Amount(500), "ring issuance is every ring together");
    check(t.total == Amount(680), "total issuance is main chain plus rings");
    check(t.fed_rings == Amount(13), "ring primes the Fed fund holds");
    check(t.cash_out == Amount(400), "cash outstanding");
    // The point of the sums: transfers and fees must never be read as new money.
    check(t.total == *Amount(180).add(Amount(500)), "sent, received and fee lines are not issuance");

    const auto j = supplyJson(a);
    has(j, "\"height\":1000");
    has(j, "\"issued\":\"680\"");
    has(j, "\"rings_issued\":\"500\"");
    has(j, "\"fed_fund_rings\":\"13\"");
    has(j, "\"block_rewards\":\"150\"");
    has(j, "\"fed_tax\":\"30\"");
    has(j, "\"fed_fund\":\"7\"");
    has(j, "\"fee_pool\":\"11\"");
    has(j, "\"cash_outstanding\":\"400\"");
    has(j, "\"d\":\"-15\"");           // a negative discriminant survives as written
    has(j, "\"frontier\":\"101\"");
    has(j, "\"inert\":5");
    has(j, "\"ramified3\":2");
    lacks(j, "\"split\":0");           // a shape with no rows is left out, not written as zero
    has(j, "\"stamp\":true");
    has(j, "\"spent\":6");
    has(j, "\"closed\":false");
    check(j.front() == '{' && j.back() == '}', "the supply writer returns one object, no newline");
    // Amounts are strings: they are 128-bit and a reader in a language with 64-bit integers would
    // silently round them if they came as JSON numbers.
    lacks(j, "\"issued\":680");
}

void ringsChecks() {
    query::RingsAnswer a;
    a.height = 2000;
    a.open_commits = 3;
    a.more = true;
    query::RingInfo plain;
    plain.number = 1;
    plain.ring_id = Hash256{};
    plain.d = Integer("49");
    plain.founder = "pchy3_aaa";
    plain.payee = "pchy3_bbb";
    plain.opened = 50;
    plain.frontier = Integer("867743");
    a.rings.push_back(plain);
    query::RingInfo burdened = plain;
    burdened.number = 2;
    burdened.paused = true;
    burdened.part2 = true;
    burdened.lien_note = Hash256{{1}};
    burdened.lien_grace = 30;
    burdened.lien_owner = "pchy3_lender";
    burdened.diverted_note = Hash256{{2}};
    burdened.diverted_owner = "pchy3_arrested";
    burdened.auction_end = 2100;
    burdened.auction_best = "pchy3_bidder";
    burdened.auction_amount = Amount(999);
    a.rings.push_back(burdened);

    const auto j = ringsJson(a);
    has(j, "\"height\":2000");
    has(j, "\"open_commits\":3");
    has(j, "\"more\":true,\"next\":\"");
    has(j, "\"d\":\"49\"");
    has(j, "\"founder\":\"pchy3_aaa\"");
    has(j, "\"payee\":\"pchy3_bbb\"");
    has(j, "\"frontier\":\"867743\"");
    has(j, "\"paused\":true");
    has(j, "\"part2\":true");
    has(j, "\"lien\":{");
    has(j, "\"grace\":30");
    has(j, "\"owner\":\"pchy3_lender\"");
    has(j, "\"diverted\":{");
    has(j, "\"owner\":\"pchy3_arrested\"");
    has(j, "\"auction\":{\"ends\":2100");
    has(j, "\"amount\":\"999\"");
    // The optional blocks must appear only for the ring that has them, or a client would show a lien
    // on a ring that carries none. Ring 1 is written first, so its object ends before ring 2 begins.
    const auto first_ring_end = j.find("},{");
    check(first_ring_end != std::string::npos, "two rings are written");
    const auto first = j.substr(0, first_ring_end);
    check(first.find("\"lien\"") == std::string::npos, "an unpledged ring has no lien block");
    check(first.find("\"auction\"") == std::string::npos, "a ring not at auction has no auction block");
    check(first.find("\"diverted\"") == std::string::npos, "a ring with no diversion has no diverted block");
    check(j.front() == '{' && j.back() == '}', "the rings writer returns one object, no newline");
}

void parametersChecks() {
    query::GovernanceAnswer a;
    a.height = 3000;
    a.votes_truncated = true;
    query::GovernanceParam p;
    p.id = 1;
    p.history = {{0, u128(1000000)}, {2500, u128(1500000)}};
    a.params.push_back(p);
    query::GovernanceParam q;  // a parameter with no history at all: must not be written as garbage
    q.id = 99999;
    a.params.push_back(q);
    query::ProposalEntry e;
    e.id = Hash256{{3}};
    e.kind = 4;
    e.effective_height = 3100;
    e.expiry_height = 3200;
    e.votes = 2;
    e.quorum = 2;
    e.scheduled = true;
    a.proposals.push_back(e);

    const auto j = parametersJson(a);
    has(j, "\"height\":3000");
    has(j, "\"votes_truncated\":true");
    has(j, "\"id\":1");
    // The value in force is the newest entry, not the oldest.
    has(j, "\"value\":\"1500000\"");
    has(j, "\"since\":2500");
    has(j, "[0,\"1000000\"]");
    has(j, "[2500,\"1500000\"]");
    has(j, "\"value\":\"\"");     // no history: an empty value, and since 0
    has(j, "\"name\":\"?\"");     // an id the build does not know is named "?", not left blank
    has(j, "\"effective\":3100");
    has(j, "\"expiry\":3200");
    has(j, "\"votes\":2");
    has(j, "\"quorum\":2");
    has(j, "\"scheduled\":true");
    check(j.front() == '{' && j.back() == '}', "the parameters writer returns one object, no newline");
}

void historyChecks() {
    query::HistoryAnswer a;
    a.index_height = 900;
    a.more = true;
    a.next_before = 1234;
    query::HistoryEntry e;
    e.event.height = 899;
    e.event.kind = query::EventKind::RingAward;
    e.event.asset.ring = 1;
    e.event.asset.q = Integer("873767");
    e.event.asset.index = 2;
    e.event.amount = Amount(15794);
    e.balance = Amount(15794);
    a.entries.push_back(e);
    const auto j = historyJson("pchy3_me", a);
    has(j, "{\"height\":900,\"address\":\"pchy3_me\",\"more\":true,\"next\":\"1234\"");
    has(j, "\"ring\":1,\"asset\":\"873767\",\"index\":2");  // flat, as in holdings
    a.more = false;
    lacks(historyJson("pchy3_me", a), "\"next\"");
}

void helperChecks() {
    const Hash256 tip{{7}};
    check(withTip("{\"height\":12,\"x\":1}", 12, tip) == "{\"height\":12,\"tip\":" + js(tip) + ",\"x\":1}", "the tip follows the height");
    check(pageJson(false, "abc") == ",\"more\":false", "no cursor on the last page");
    check(u128Text(0) == "0", "u128Text of zero");
    check(u128Text(1) == "1", "u128Text of one");
    check(u128Text(1000000) == "1000000", "u128Text of a parameter-sized value");
    // The whole reason this helper exists: u128 has no stream operator, and a value past 64 bits must
    // not be truncated on the way out.
    const u128 big = (u128(1) << 64) + 1;
    check(u128Text(big) == "18446744073709551617", "u128Text past 64 bits");
    u128 max = 0;
    max = ~max;
    check(u128Text(max) == "340282366920938463463374607431768211455", "u128Text of the largest u128");

    check(std::string(shapeName(0)).empty(), "shape 0 is unused");
    check(std::string(shapeName(1)) == "inert", "shape 1");
    check(std::string(shapeName(7)) == "ramified3", "shape 7");
    check(std::string(shapeName(8)).empty(), "a shape past the table is empty, not out of bounds");
    check(std::string(shapeName(99)).empty(), "a far shape is empty, not out of bounds");
}


void notesChecks() {
    query::NotesAnswer a;
    a.height = 500;
    a.more = true;
    query::NoteEntry e;
    e.id = Hash256{{9}};
    e.note.issuer = "pchy3_issuer";
    e.note.holder = "pchy3_holder";
    e.note.issued = 100;
    e.note.schedule = {{200, Amount(40)}, {400, Amount(60)}};  // 100 in total
    e.note.paid = Amount(40);                                   // the first payment is met
    e.note.recourse = {"pchy3_endorser"};
    e.account_lien = true;
    a.notes.push_back(e);
    query::NoteEntry late = e;            // a note whose due payment was not met by the height asked
    late.id = Hash256{{10}};
    late.note.paid = Amount(0);
    late.account_lien = false;
    a.notes.push_back(late);

    const auto j = notesJson(a);
    has(j, "\"height\":500");
    has(j, "\"more\":true,\"next\":\"");
    has(j, "\"issuer\":\"pchy3_issuer\"");
    has(j, "\"holder\":\"pchy3_holder\"");
    has(j, "\"issued\":100");
    has(j, "\"total\":\"100\"");
    has(j, "\"paid\":\"40\"");
    has(j, "\"account_lien\":true");
    has(j, "\"recourse\":[\"pchy3_endorser\"]");
    has(j, "{\"height\":200,\"amount\":\"40\"}");
    has(j, "{\"height\":400,\"amount\":\"60\"}");
    // What a wallet would otherwise work out for itself.
    has(j, "\"outstanding\":\"60\"");                 // 100 total less 40 paid
    has(j, "\"next_payment\":{\"height\":400,\"amount\":\"60\"}");

    // The first note paid what fell due by height 500? No: 40 was paid but 100 had fallen due, so it
    // is overdue. The engine's own helpers decide this, and the writer must report what they say.
    const Amount overdue_first = noteOverdueAmount(a.notes[0].note, a.height);
    const Amount overdue_late = noteOverdueAmount(a.notes[1].note, a.height);
    check(overdue_first == Amount(60), "the partly paid note is overdue by what is left of what fell due");
    check(overdue_late == Amount(100), "the unpaid note is overdue by everything that fell due");
    has(j, "\"overdue\":\"60\"");
    has(j, "\"overdue\":\"100\"");
    has(j, "\"overdue_now\":true");

    // One note on its own is written the same way, which is what the explorer prints.
    const auto one = noteJson(e.id, e.note, e.account_lien, a.height);
    check(one.front() == '{' && one.back() == '}', "one note is one object");
    check(one.find("\"outstanding\"") == std::string::npos,
          "the single-note writer adds nothing: the explorer's output must not change");
    check(j.find(one.substr(1, 40)) != std::string::npos, "the list writes the same note object");

    query::NotesAnswer empty;
    empty.height = 7;
    const auto je = notesJson(empty);
    has(je, "\"height\":7");
    has(je, "\"notes\":[]");
    check(je.find("\"more\":false") != std::string::npos, "no notes is not a truncated answer");
}

void banksChecks() {
    query::BanksAnswer a;
    a.height = 600;
    a.discount_rate = 250;
    a.interbank_rate = 300;
    query::BankEntry b;
    b.id = Hash256{{4}};
    b.name = "Bank A";
    b.registered = 120;
    b.active = true;
    b.reserve = "pchy3_reserve";
    b.deposits = Amount(5000);
    b.customers = 12;
    b.deposit = Amount(250);          // the asking address's own
    b.rate = 400;
    b.next_rate = 300;
    b.next_rate_at = 700;
    b.fed_shares = Amount(9);
    b.endpoint = "bank-a.example:9450";
    b.service_key = Bytes{0xab, 0xcd};
    b.owners = {{"pchy3_owner", Amount(100)}};
    b.roles = {{BankRole::Deposit, "pchy3_deposit_role"}};
    b.fx = {{1, FxPosition{Amount(11), Amount(22)}}};
    b.fx_disputes = 1;
    b.fx_claims = 2;
    a.banks.push_back(b);
    query::RedemptionEntry r;
    r.id = Hash256{{5}};
    r.redemption = {b.id, "pchy3_customer", "pchy3_payee", Amount(77), 640};
    a.redemptions.push_back(r);
    query::LoanEntry l;
    l.id = Hash256{{6}};
    a.loans.push_back(l);

    // The customer's answer: enough to find a bank and deal with it, and nothing of the console's.
    const auto c = banksJson(a, true, false);
    has(c, "\"height\":600");
    has(c, "\"name\":\"Bank A\"");
    has(c, "\"active\":true");
    has(c, "\"frozen\":false");
    has(c, "\"reserve_short\":false");
    has(c, "\"rate\":400");
    has(c, "\"next_rate\":300");
    has(c, "\"next_rate_at\":700");
    has(c, "\"endpoint\":\"bank-a.example:9450\"");
    has(c, "\"service_key\":\"abcd\"");
    has(c, "\"deposit\":\"250\"");
    has(c, "\"redemptions\":[{\"id\":");
    // Not the console's business, and a customer app showing it would be showing the bank's books.
    lacks(c, "\"owners\"");
    lacks(c, "\"roles\"");
    lacks(c, "\"fx\"");
    lacks(c, "\"customers\"");
    lacks(c, "\"deposits\"");
    lacks(c, "\"fed_shares\"");
    lacks(c, "\"loans\"");
    lacks(c, "\"discount_rate\"");
    lacks(c, "\"fx_disputes\"");

    has(c, "\"payee\":\"pchy3_payee\",\"amount\":\"77\",\"due\":640,\"overdue\":false");
    has(c, "\"deposit_addresses\":[\"pchy3_deposit_role\"]");
    has(c, "\"redemptions_more\":false");

    // Nobody in particular asking: no deposit of "0", and not every other customer's redemptions.
    const auto anyone = banksJson(a, false, false);
    lacks(anyone, "\"deposit\":");
    lacks(anyone, "\"redemptions\"");
    has(anyone, "\"deposit_addresses\":[\"pchy3_deposit_role\"]");

    // `more` may mean the redemptions were cut, not the banks: then there is no bank cursor to follow.
    query::BanksAnswer cut = a;
    cut.more = true;
    cut.redemptions.assign(query::kDefaultPage, r);
    has(banksJson(cut, true, false), "\"more\":false");
    has(banksJson(cut, true, false), "\"redemptions_more\":true");
    query::BanksAnswer paged = a;
    paged.more = true;
    paged.banks.assign(query::kDefaultPage, b);
    has(banksJson(paged, true, false), "\"more\":true,\"next\":" + js(b.id));

    // With full, everything the record holds.
    const auto f = banksJson(a, true, true);
    has(f, "\"discount_rate\":250");
    has(f, "\"interbank_rate\":300");
    has(f, "\"reserve\":\"pchy3_reserve\"");
    has(f, "\"deposits\":\"5000\"");
    has(f, "\"customers\":12");
    has(f, "\"fed_shares\":\"9\"");
    has(f, "\"fx_disputes\":1");
    has(f, "\"fx_claims\":2");
    has(f, "\"address\":\"pchy3_owner\"");
    has(f, "\"shares\":\"100\"");
    has(f, "\"address\":\"pchy3_deposit_role\"");
    has(f, "\"currency\":1");
    has(f, "\"bought\":\"11\"");
    has(f, "\"sold\":\"22\"");
    has(f, "\"loans\":[{\"id\":");
    // The customer fields are still there: full adds, it does not replace.
    has(f, "\"endpoint\":\"bank-a.example:9450\"");
    has(f, "\"deposit\":\"250\"");

    // A bank with no service record must not advertise an endpoint or a key.
    query::BanksAnswer q = a;
    q.banks[0].endpoint.clear();
    q.banks[0].service_key.clear();
    q.banks[0].next_rate_at = 0;
    const auto n = banksJson(q, true, false);
    lacks(n, "\"endpoint\"");
    lacks(n, "\"service_key\"");
    lacks(n, "\"next_rate\"");   // no announced change: not written as zero
    has(n, "\"rate\":400");

    // A frozen bank short of reserve: both facts must reach the customer, who cannot deposit.
    query::BanksAnswer z = a;
    z.banks[0].frozen = true;
    z.banks[0].frozen_at = 650;
    z.banks[0].active = false;
    z.banks[0].reserve_short = true;
    const auto zj = banksJson(z, true, false);
    has(zj, "\"frozen\":true");
    has(zj, "\"active\":false");
    has(zj, "\"reserve_short\":true");
    check(banksJson(z, true, false).front() == '{' && banksJson(z, true, false).back() == '}',
          "the banks writer returns one object, no newline");
}
}  // namespace

int main() {
    std::printf("json writer tests\n");
    supplyChecks();
    ringsChecks();
    parametersChecks();
    notesChecks();
    banksChecks();
    historyChecks();
    helperChecks();
    std::printf("json writers: %s (%d checks)\n", failures == 0 ? "PASS" : "FAIL", checks);
    return failures == 0 ? 0 : 1;
}
