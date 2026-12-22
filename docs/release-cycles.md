# Release cycles: debts after 7 years, rings after 49 (idea, 2026-12-22)

Status: **idea, not decided, not designed.** Founder, 2026-12-22, after reading about the
sabbatical and jubilee years: "after 7 years a debt is released and after 49 years the ring
lease is released too". Noted for later, next to lending and rings ([monetary-layer.md](monetary-layer.md),
"Lending: rings are land", "Leasing rings", "Ring mortgages").

## The precedent

- **Shmita (Deuteronomy 15):** every 7th year, debts between Israelites were released.
  Lenders stopped lending as the 7th year came near, so about the 1st century BCE Hillel
  introduced the **prosbul**: the lender handed the debt to a court before the release, and
  debts held by a court were not released.
- **Jubilee (Leviticus 25):** in the 50th year, after seven times seven years, land went back to
  the families it had been given to. Land was never sold outright, only its use until the
  jubilee, and its price was set by the years left: "according to the number of years after
  the jubilee you shall buy" (Leviticus 25:15).
- A release written into the rules, the same for everyone, enforced by the community. The
  chain can enforce such a rule exactly, with no court.

## How it could map onto PrimeChain

**Debt release (the 7-year rule).**
- A note, a bank loan or a lien still open 7 years after it was issued is cancelled by the
  protocol: the debtor owes nothing more, any lien on a ring ends, the holder writes it off.
- Effect: no debt is perpetual; terms above 7 years cannot exist; lenders price the risk of
  the release into the rate.
- The prosbul question returns at once: may a loan be rolled into a new note before its
  release? If yes, the rule only limits single contracts; if no, the chain must see through
  refinancing, which is hard. A middle way: the release applies to the debtor, so a new note
  between the same parties starts a new clock only with the debtor's own signature.

**Ring jubilee (the 49-year rule).**
- A ring's founder (the one who committed and revealed it) is its permanent root. Whoever
  later holds it, by sale (`RING_PAYEE`), lease or foreclosure, holds it until the next jubilee,
  then owner and payee return to the founder's address (or an heir address the founder named).
- Effect: a ring is never sold outright, only its income up to the jubilee. Its price gets a
  natural formula, the present value of the income up to the jubilee, falling as the jubilee
  nears, as land in Leviticus 25:15. Leases (`RING_LEASE`) already end at a height; the
  jubilee is the longest possible lease.
- Fixed cycles (every ring at the same chain-wide jubilee height) or per-ring cycles (49 years
  from each ring's opening): the biblical jubilee is one for everybody; per ring is simpler.

## Questions before any design

1. **What a year is on chain.** There is no clock brake (decided 2026-12-15) and block pace
   varies, so a year must be a count of blocks (at an assumed pace) or measured by work. A
   count of blocks is simplest and deterministic.
2. **A lost founder key:** where does a ring go at its jubilee? An heir address set in advance,
   the Fed fund, or the current holder keeps it.
3. **Promises past the release:** coupons sold ahead, note payments due after year 7, a lease
   running past the jubilee: cut at the release, or forbidden when made.
4. **Banks:** deposits are notes; does the 7-year rule apply to deposits too (a dormant
   account released to the bank?) or only to loans. Probably only to debts owed by a
   borrower, not to a bank's own liabilities.
5. **Interaction with existing rules:** note maturity limits, lien grace (`lien_min_grace`),
   auctions, ring mortgages.

## Why it is worth keeping

It gives the chain's finance a long, well-known precedent instead of a new invention: a
debt cycle and a land cycle written into the rules, as they were in the oldest written law on
credit. It also gives rings a principled price and limits how long debt can pile up.
