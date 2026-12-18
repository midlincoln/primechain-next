#!/usr/bin/env python3
"""The reference bank desk (docs/reference-bank.md): the bank's own decisions, in Python.

The desk sets prices and quotes, keeps every quote and order, and records who did what. It answers the
bank's protocol server (primechain-next-bank, C++) on a local socket, one JSON line each way; the server
signs and sends. Everything on our chain goes through primechain-next-wallet.

    pcdesk.py --config desk.toml serve                  run the desk (the server asks it)
    pcdesk.py --config desk.toml status                 prices, pause, recent quotes, approvals waiting
    pcdesk.py --config desk.toml operator add NAME --user UNIXUSER --role ROLE
    pcdesk.py --config desk.toml operator list
    pcdesk.py --config desk.toml price set BTC --mid P --spread PCT --max-buy N --max-sell N
    pcdesk.py --config desk.toml pause | resume
    pcdesk.py --config desk.toml approvals | approve ID | reject ID
    pcdesk.py --config desk.toml log [--last N]

Operators are named people with roles: admin (operators), dealer (prices, pause), treasurer (the bank's
money: from step 3), viewer (read only). Who runs a command is the Unix user, mapped to an operator; root
may act for one with --as NAME. A price move larger than `approval_move_pct` waits for a second operator.

Step 3: the customer sells. An order gets a deposit (a fresh signet address, or the bank's Nile address
with a unique exact amount) and a deadline; the watcher sees the payment, waits until it is final and
pays the primes (FX_TRADE by amount) with the hot operations key up to the limits. Above them a
treasurer pays with their own key, and above `second_approval` another operator approves first.

    pcdesk.py --config desk.toml orders [--all]         orders that are open or need a person
    pcdesk.py --config desk.toml order ID               one order, and the command to pay it by hand
    pcdesk.py --config desk.toml paid ID --tx HASH      (treasurer) record a payment made by hand
    pcdesk.py --config desk.toml resolve ID --note TEXT (treasurer) close a late, wrong or unclear order
"""
import argparse
import json
import os
import pwd
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import btcaddr  # noqa: E402
import chains  # noqa: E402

ROLES = ("admin", "dealer", "treasurer", "viewer")
CURRENCIES = {"BTC": (1, 8), "USDT": (2, 6)}  # name: (the chain's currency number, decimals)
BY_NUMBER = {n: (name, d) for name, (n, d) in CURRENCIES.items()}
MICRO = 10**6  # micro-units per P

SCHEMA = """
create table if not exists operators (name text primary key, unix_user text unique not null, role text not null, added real not null);
create table if not exists prices (currency text primary key, mid integer not null, spread_bp integer not null,
                                   max_buy integer not null, max_sell integer not null, set_by text not null, at real not null);
create table if not exists state (key text primary key, value text not null);
create table if not exists quotes (id text primary key, currency integer not null, side text not null, primes integer not null,
                                   other integer not null, until integer not null, quote text not null, at real not null);
create table if not exists approvals (id integer primary key autoincrement, action text not null, detail text not null,
                                      requested_by text not null, at real not null, status text not null default 'waiting',
                                      decided_by text, decided_at real);
create table if not exists orders (id text primary key, quote_id text unique not null, quote text not null,
                                   currency integer not null, primes integer not null, other integer not null,
                                   customer text not null, refund_address text not null, deposit text not null,
                                   amount integer not null, btc_index integer, until integer not null, state text not null,
                                   txid text, seen_height integer, paid_tx text, paid_auto integer not null default 0,
                                   paid_at real, note text, at real not null, updated real not null);
create table if not exists audit (id integer primary key autoincrement, at real not null, who text not null, action text not null,
                                  detail text not null);
"""


class DeskError(Exception):
    pass


class WalletChain:
    """Our chain, through primechain-next-wallet (the follower's index, and the validator for payments)."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.base = [cfg["wallet"]]
        self.net = ["--network", cfg["network"]]

    def _run(self, args, timeout=60):
        env = dict(os.environ, HOME=os.path.dirname(self.cfg["db"]))
        r = subprocess.run(self.base + args + self.net, capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, r.stdout, r.stderr

    def height(self):
        code, out, _ = self._run(["banks", "--query", self.cfg["query"], "--bank", self.cfg["bank"], "--json"])
        try:
            return int(json.loads(out)["height"]) if code == 0 else None
        except (ValueError, KeyError):
            return None

    def position(self, name):
        code, out, _ = self._run(["fx-orders", "--query", self.cfg["query"], "--bank", self.cfg["bank"], "--json"])
        code2, out2, _ = self._run(["banks", "--query", self.cfg["query"], "--bank", self.cfg["bank"], "--json"])
        if code or code2:
            return None
        o, b = json.loads(out), json.loads(out2)
        label = "BTC" if name == "BTC" else "USDT-TRON"
        net = 0
        for p in o.get("positions", []):
            if p["currency"] == label:
                net = coin_amount(p["bought"], name) - coin_amount(p["sold"], name)
        price = None
        for p in o.get("prices", []):
            if p["currency"] == label:
                price = prime_amount(p["primes_per_coin"])
        return net, price, prime_amount(b["banks"][0]["capital"])

    def pay(self, quote_hex, customer, txid, order):
        with tempfile.NamedTemporaryFile("w", suffix=".quote", dir=os.path.dirname(self.cfg["db"]), delete=False) as f:
            f.write(quote_hex + "\n")
        try:
            args = ["fx-pay", "--connect", self.cfg["connect"], "--key", self.cfg["hot_key"], "--quote", f.name, "--to", customer,
                    "--other-tx", txid, "--order", order, "--yes"]
            if self.cfg.get("hot_passphrase_file"):
                args += ["--passphrase-file", self.cfg["hot_passphrase_file"]]
            code, out, err = self._run(args, timeout=120)
        finally:
            os.unlink(f.name)
        for line in out.splitlines():
            if line.endswith(": accepted"):
                return line.split()[-2].rstrip(":")
        raise RuntimeError((err or out).strip().splitlines()[-1] if (err or out).strip() else f"exit {code}")

    def tx_state(self, h):
        code, out, _ = self._run(["tx", "--hash", h, "--query", self.cfg["query"], "--json"])
        try:
            return json.loads(out).get("state", "unknown")
        except ValueError:
            return "unknown"


def make_watchers(cfg):
    w = {}
    if "btc" in cfg:
        w["BTC"] = chains.BitcoinWatcher(cfg["btc"].get("api", "https://mempool.space/signet/api"), int(cfg["btc"].get("confirmations", 1)))
    if "usdt" in cfg:
        w["USDT"] = chains.TronUsdtWatcher(cfg["usdt"].get("api", "https://nile.trongrid.io"),
                                           cfg["usdt"].get("contract", "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf"))
    return w


class Desk:
    LOCK = threading.Lock()  # the server's requests and the watcher take turns
    def __init__(self, config, chain=None, watchers=None):
        self.cfg = config
        self.chain = chain
        self.watchers = watchers or {}
        self.lock = Desk.LOCK
        self.db = sqlite3.connect(config["db"], isolation_level=None)
        self.db.execute("pragma journal_mode=wal")
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ operators, audit, approvals

    def log(self, who, action, detail):
        self.db.execute("insert into audit (at, who, action, detail) values (?,?,?,?)", (time.time(), who, action, json.dumps(detail)))

    def operator(self, as_name=None):
        """The operator running this command: the Unix user's, or --as NAME for root."""
        user = pwd.getpwuid(os.getuid()).pw_name
        if as_name:
            if os.getuid() != 0:
                raise DeskError("only root may act for another operator (--as)")
            row = self.db.execute("select name, role from operators where name=?", (as_name,)).fetchone()
        else:
            row = self.db.execute("select name, role from operators where unix_user=?", (user,)).fetchone()
        if not row:
            raise DeskError(f"the Unix user {user} is not an operator of this desk" + (" (--as)" if as_name else ""))
        return row  # (name, role)

    def need(self, op, *roles):
        if op[1] not in roles and op[1] != "admin":
            raise DeskError(f"{op[0]} is a {op[1]}; this needs a " + " or ".join(roles))

    def add_operator(self, op, name, unix_user, role):
        if role not in ROLES:
            raise DeskError("role must be one of " + ", ".join(ROLES))
        first = self.db.execute("select count(*) from operators").fetchone()[0] == 0
        if not first:
            self.need(op, "admin")
        elif role != "admin":
            raise DeskError("the first operator must be an admin")
        self.db.execute("insert into operators values (?,?,?,?)", (name, unix_user, role, time.time()))
        self.log(op[0] if op else name, "operator-add", {"name": name, "user": unix_user, "role": role})

    def request_approval(self, op, action, detail):
        cur = self.db.execute("insert into approvals (action, detail, requested_by, at) values (?,?,?,?)",
                              (action, json.dumps(detail), op[0], time.time()))
        self.log(op[0], "approval-requested", {"id": cur.lastrowid, "action": action, **detail})
        return cur.lastrowid

    def decide(self, op, approval_id, approve):
        row = self.db.execute("select action, detail, requested_by, status from approvals where id=?", (approval_id,)).fetchone()
        if not row or row[3] != "waiting":
            raise DeskError(f"no approval {approval_id} is waiting")
        action, detail, requester, _ = row
        if requester == op[0]:
            raise DeskError("a second operator must decide: you asked for it")
        detail = json.loads(detail)
        if action == "price-set":
            self.need(op, "dealer")
        if action == "fx-pay":
            self.need(op, "treasurer")
            state = "waiting" if approve else "check"
            self.set_state(detail["order"], state, who=op[0],
                           note="approved: another treasurer pays by hand" if approve else "the payment was not approved")
        if approve:
            self.apply(action, detail, requester, approved_by=op[0])
        self.db.execute("update approvals set status=?, decided_by=?, decided_at=? where id=?",
                        ("approved" if approve else "rejected", op[0], time.time(), approval_id))
        self.log(op[0], "approved" if approve else "rejected", {"id": approval_id, "action": action})

    def apply(self, action, detail, who, approved_by=None):
        if action == "price-set":
            self.db.execute("insert or replace into prices values (?,?,?,?,?,?,?)",
                            (detail["currency"], detail["mid"], detail["spread_bp"], detail["max_buy"], detail["max_sell"],
                             who + (f" (approved by {approved_by})" if approved_by else ""), time.time()))
            self.log(who, "price-set", {**detail, **({"approved_by": approved_by} if approved_by else {})})

    # ------------------------------------------------------------ prices

    def set_price(self, op, currency, mid, spread_pct, max_buy, max_sell):
        """mid in micro-units per whole coin; max amounts in the coin's smallest unit."""
        self.need(op, "dealer")
        if currency not in CURRENCIES:
            raise DeskError("currency must be BTC or USDT")
        spread_bp = round(spread_pct * 100)
        if mid <= 0 or not 0 < spread_bp < 5000:
            raise DeskError("the mid price must be positive and the spread between 0 and 50%")
        detail = {"currency": currency, "mid": mid, "spread_bp": spread_bp, "max_buy": max_buy, "max_sell": max_sell}
        old = self.db.execute("select mid from prices where currency=?", (currency,)).fetchone()
        move = self.cfg.get("approval_move_pct", 10)
        if old and abs(mid - old[0]) * 100 > move * old[0]:
            return self.request_approval(op, "price-set", detail)
        self.apply("price-set", detail, op[0])
        return None

    def paused(self):
        row = self.db.execute("select value from state where key='paused'").fetchone()
        return bool(row and row[0] == "1")

    def set_paused(self, op, paused):
        self.need(op, "dealer")
        self.db.execute("insert or replace into state values ('paused', ?)", ("1" if paused else "0",))
        self.log(op[0], "pause" if paused else "resume", {})

    def sides(self, currency):
        """(bank_buys, bank_sells, max_buy, max_sell) in micro-units per whole coin and smallest units; zeros if closed."""
        row = self.db.execute("select mid, spread_bp, max_buy, max_sell from prices where currency=?", (currency,)).fetchone()
        if not row or self.paused():
            return 0, 0, 0, 0
        mid, spread_bp, max_buy, max_sell = row
        half = mid * spread_bp // 20000
        return mid - half, mid + half, max_buy, max_sell

    # ------------------------------------------------------------ orders (step 3: the customer sells)
    # States: ordered -> seen (paid before the deadline) -> confirmed -> paying -> submitted -> paid.
    # A person is needed for: late, wrong, expired, waiting (over the limits), approval, check, failed.
    OPEN = ("ordered", "seen", "confirmed", "approval", "waiting", "paying", "submitted")
    ATTENTION = ("late", "wrong", "check", "failed", "approval", "waiting")

    def set_state(self, oid, state, who="service", **fields):
        cols = "".join(f", {k}=?" for k in fields)
        self.db.execute(f"update orders set state=?, updated=?{cols} where id=?", (state, time.time(), *fields.values(), oid))
        self.log(who, "order-" + state, {"order": oid, **{k: v for k, v in fields.items() if v is not None}})

    def order(self, quote_id, customer, refund_address, height):
        q = self.db.execute("select currency, side, primes, other, until, quote from quotes where id=?", (quote_id,)).fetchone()
        if not q:
            return {"ok": "0", "reason": "this desk did not give that quote"}
        currency, side, primes, other, until, quote = q
        if side != "sell":
            return {"ok": "0", "reason": "to buy, lock the primes with fx-buy; orders are for selling to the bank"}
        if height > until:
            return {"ok": "0", "reason": "the quote expired; ask for a new one"}
        if self.paused():
            return {"ok": "0", "reason": "the desk is paused"}
        if not customer.startswith(("pcpq1_", "pchy2_")) or len(customer) > 128 or not refund_address or len(refund_address) > 128:
            return {"ok": "0", "reason": "an order names the customer's prime address and a refund address"}
        if self.db.execute("select 1 from orders where quote_id=?", (quote_id,)).fetchone():
            return {"ok": "0", "reason": "this quote already has an order"}
        name = BY_NUMBER[currency][0]
        why = self.position_room(name, other)
        if why:
            return {"ok": "0", "reason": why}
        cfg = self.cfg.get(name.lower(), {})
        if name == "BTC":
            if "xpub" not in cfg:
                return {"ok": "0", "reason": "this desk takes no BTC yet"}
            index = int((self.db.execute("select value from state where key='btc_next'").fetchone() or ("0",))[0])
            self.db.execute("insert or replace into state values ('btc_next', ?)", (str(index + 1),))
            deposit, amount = btcaddr.receive_address(cfg["xpub"], index, cfg.get("hrp")), other
        else:
            if "address" not in cfg:
                return {"ok": "0", "reason": "this desk takes no USDT yet"}
            taken = {r[0] for r in self.db.execute(
                "select amount from orders where currency=? and state in ('ordered','seen')", (currency,))}
            offsets = [o for o in range(1, 1000) if other - o > 0 and other - o not in taken]
            if not offsets:
                return {"ok": "0", "reason": "too many open USDT orders; try again shortly"}
            index, deposit, amount = None, cfg["address"], other - offsets[0]
        oid = os.urandom(32).hex()
        deadline = height + int(cfg.get("deadline_blocks", 1200))
        now = time.time()
        self.db.execute("insert into orders (id, quote_id, quote, currency, primes, other, customer, refund_address, deposit, amount,"
                        " btc_index, until, state, at, updated) values (?,?,?,?,?,?,?,?,?,?,?,?,'ordered',?,?)",
                        (oid, quote_id, quote, currency, primes, other, customer, refund_address, deposit, amount, index, deadline, now, now))
        self.log("service", "order", {"order": oid, "quote": quote_id, "currency": name, "primes": primes, "amount": amount,
                                      "deposit": deposit, "until": deadline})
        return {"ok": "1", "order": oid, "deposit": deposit, "amount": str(amount), "until": str(deadline)}

    def position_room(self, name, extra):
        """Why an order of `extra` would break the chain's 20% position limit, or ''."""
        if not self.chain:
            return ""
        number, decimals = CURRENCIES[name]
        pos = self.chain.position(name)  # (bought - sold, price per coin in micro-P or None, capital in micro-P)
        if pos is None:
            return "the desk cannot read the bank's position; try again shortly"
        net, price, capital = pos
        pending = sum(r[0] for r in self.db.execute(
            "select other from orders where currency=? and state in ('ordered','seen','confirmed','approval','waiting','paying','submitted')", (number,)))
        total = net + pending + extra
        if price is None:
            cap = 10**8 if name == "BTC" else 10**11  # parameters 75 and 76: the open position before any price
            return "" if total <= cap else f"the bank's {name} position is full; try a smaller amount"
        return "" if total * price // 10**decimals <= capital * 2000 // 10000 else f"the bank's {name} position is full; try a smaller amount"

    def watch_once(self):
        """One pass over the open orders. Returns the number of state changes."""
        height = self.chain.height()
        if height is None:
            return 0
        changes = 0
        usdt_cache = {}
        claimed = {r[0] for r in self.db.execute("select txid from orders where txid is not null")}
        rows = self.db.execute("select id, currency, deposit, amount, until, state, txid, primes, paid_tx from orders "
                               "where state in ('ordered','seen','confirmed','paying','submitted')").fetchall()
        for oid, currency, deposit, amount, until, state, txid, primes, paid_tx in rows:
            name = BY_NUMBER[currency][0]
            if state in ("ordered", "seen"):
                try:
                    if name == "BTC":
                        pays = self.watchers["BTC"].payments(deposit)
                    else:
                        if deposit not in usdt_cache:
                            usdt_cache[deposit] = self.watchers["USDT"].payments(deposit)
                        pays = [p for p in usdt_cache[deposit] if p.amount == amount and (p.txid == txid or p.txid not in claimed)]
                except Exception as e:  # an API outage only delays
                    self.log("service", "watch-error", {"order": oid, "error": str(e)[:200]})
                    continue
                if state == "ordered":
                    if not pays:
                        if height > until + int(self.cfg.get(name.lower(), {}).get("deadline_blocks", 1200)):
                            self.set_state(oid, "expired")
                            changes += 1
                        continue
                    total = sum(p.amount for p in pays)
                    first = pays[0].txid
                    claimed.add(first)
                    if len(pays) > 1 or total != amount:
                        self.set_state(oid, "wrong", txid=first, note=f"received {total} in {len(pays)} payment(s), expected {amount}")
                    elif height > until:
                        self.set_state(oid, "late", txid=first, seen_height=height)
                    else:
                        self.set_state(oid, "seen", txid=first, seen_height=height)
                    changes += 1
                    if self.db.execute("select state from orders where id=?", (oid,)).fetchone()[0] != "seen":
                        continue
                    state, txid = "seen", first
                    pays = [p for p in pays if p.txid == first]
                if state == "seen" and any(p.txid == txid and p.final for p in pays):
                    self.set_state(oid, "confirmed")
                    changes += 1
                    state = "confirmed"
            if state == "confirmed":
                changes += self.decide_payment(oid, primes)
            elif state == "paying":
                # Recorded before the wallet ran and never finished: whether it paid is for a person to check.
                self.set_state(oid, "check", note="restarted while paying: check the chain before paying again")
                changes += 1
            elif state == "submitted":
                st = self.chain.tx_state(paid_tx)
                if st == "included":
                    self.set_state(oid, "paid", paid_at=time.time())
                    changes += 1
                elif st == "refused":
                    self.set_state(oid, "failed", note="the chain refused the payment (see wallet tx)")
                    changes += 1
        return changes

    def decide_payment(self, oid, primes):
        lim = self.cfg.get("limits", {})
        auto_trade = int(float(lim.get("auto_trade", 20)) * MICRO)
        auto_day = int(float(lim.get("auto_day", 200)) * MICRO)
        second = int(float(lim.get("second_approval", 100)) * MICRO)
        day = sum(r[0] for r in self.db.execute(
            "select primes from orders where paid_auto=1 and state in ('paying','submitted','paid') and updated > ?", (time.time() - 86400,)))
        if primes <= auto_trade and day + primes <= auto_day and self.chain:
            return self.pay(oid)
        if primes > second:
            self.request_approval(("service", "service"), "fx-pay", {"order": oid, "primes": primes})
            self.set_state(oid, "approval", note="over the second-approval limit: an operator approves, then a treasurer pays")
        else:
            self.set_state(oid, "waiting", note="over the automatic limits: a treasurer pays by hand")
        return 1

    def pay(self, oid):
        quote, customer, txid = self.db.execute("select quote, customer, txid from orders where id=?", (oid,)).fetchone()
        self.set_state(oid, "paying", paid_auto=1)  # written before the wallet runs: a restart never pays twice
        try:
            h = self.chain.pay(quote, customer, txid, oid)
        except Exception as e:
            self.set_state(oid, "failed", note=f"the wallet did not pay: {str(e)[:200]}")
            return 1
        self.set_state(oid, "submitted", paid_tx=h)
        return 1

    def manual_paid(self, op, oid, tx):
        self.need(op, "treasurer")
        row = self.db.execute("select state from orders where id=?", (oid,)).fetchone()
        if not row or row[0] not in ("waiting", "approval", "check", "failed"):
            raise DeskError("no order waiting to be paid by hand: " + oid)
        if row[0] == "approval":
            raise DeskError("this order needs a second operator's approval first (approvals, approve ID)")
        ok = self.db.execute("select decided_by from approvals where action='fx-pay' and status='approved' and detail like ?",
                             (f'%"{oid}"%',)).fetchone()
        if ok and ok[0] == op[0]:
            raise DeskError("the operator who approved may not also pay: another treasurer pays")
        self.set_state(oid, "submitted", who=op[0], paid_tx=tx)

    def resolve(self, op, oid, note):
        self.need(op, "treasurer")
        row = self.db.execute("select state from orders where id=?", (oid,)).fetchone()
        if not row or row[0] not in ("late", "wrong", "expired", "check", "failed", "waiting"):
            raise DeskError("only an order that needs a person can be resolved by hand")
        self.set_state(oid, "resolved", who=op[0], note=note)

    # ------------------------------------------------------------ the server's requests

    def handle(self, req):
        op = req.get("op")
        if op == "prices":
            out = {"ok": "1", "valid_blocks": str(self.cfg.get("prices_blocks", 40))}
            n = 0
            for name in CURRENCIES:
                buy, sell, max_buy, max_sell = self.sides(name)
                if buy == 0 and sell == 0:
                    continue
                out.update({f"currency{n}": str(CURRENCIES[name][0]), f"bank_buys{n}": str(buy), f"bank_sells{n}": str(sell),
                            f"max_buy{n}": str(max_buy), f"max_sell{n}": str(max_sell)})
                n += 1
            out["lines"] = str(n)
            return out
        if op == "quote":
            return self.quote(int(req["currency"]), req["side"], int(req["primes"]), int(req["other"]))
        if op == "quoted":
            self.db.execute("insert or ignore into quotes values (?,?,?,?,?,?,?,?)",
                            (req["id"], int(req["currency"]), req["side"], int(req["primes"]), int(req["other"]), int(req["until"]),
                             req["quote"], time.time()))
            self.log("service", "quote", {k: req[k] for k in ("id", "currency", "side", "primes", "other", "until")})
            return {"ok": "1"}
        if op == "order":
            return self.order(req["quote_id"], req["customer"], req["other_address"], int(req["height"]))
        if op == "status":
            row = self.db.execute("select state, txid, paid_tx from orders where id=?", (req["order"],)).fetchone()
            if not row:
                return {"ok": "0", "reason": "no such order"}
            return {"ok": "1", "state": row[0], "other_tx": row[1] or "", "prime_tx": row[2] or ""}
        return {"ok": "0", "reason": "unknown request"}

    def quote(self, number, side, primes, other):
        if number not in BY_NUMBER or side not in ("buy", "sell"):
            return {"ok": "0", "reason": "unknown currency or side"}
        name, decimals = BY_NUMBER[number]
        buy, sell, max_buy, max_sell = self.sides(name)
        # The customer buys the coin: the bank sells at its sell price. The customer sells: the bank buys.
        price, most = (sell, max_sell) if side == "buy" else (buy, max_buy)
        if price == 0:
            return {"ok": "0", "reason": f"the bank does not {'sell' if side == 'buy' else 'buy'} {name} now"}
        unit = 10**decimals
        if other == 0:  # primes given: the coin amount, rounded in the bank's favour
            other = primes * unit // price if side == "buy" else -(-primes * unit // price)
        else:  # coin amount given: the primes, rounded in the bank's favour
            primes = -(-other * price // unit) if side == "buy" else other * price // unit
        if other <= 0 or primes <= 0:
            return {"ok": "0", "reason": "too small to quote"}
        if other > most:
            return {"ok": "0", "reason": f"more than the bank trades at once ({most / unit:g} {name})"}
        return {"ok": "1", "primes": str(primes), "other": str(other), "valid_blocks": str(self.cfg.get("quote_blocks", 8))}

    def watch_loop(self):
        """The watcher runs on its own connection to the database (sqlite objects stay in their thread)."""
        me = Desk(self.cfg, self.chain, self.watchers)
        while True:
            try:
                with me.lock:
                    me.watch_once()
            except Exception as e:  # keep watching; the error is in the log
                try:
                    me.log("service", "watch-error", {"error": str(e)[:300]})
                except Exception:
                    pass
            time.sleep(int(self.cfg.get("watch_seconds", 30)))

    def serve(self):
        path = self.cfg["socket"]
        if os.path.exists(path):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        os.chmod(path, 0o660)
        s.listen(16)
        print(f"desk: answering on {path}", flush=True)
        if self.chain and self.watchers:
            threading.Thread(target=self.watch_loop, daemon=True).start()
        while True:
            conn, _ = s.accept()
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while b"\n" not in data and len(data) < 65536:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    req = json.loads(data.split(b"\n")[0])
                    if not isinstance(req, dict) or not all(isinstance(v, str) for v in req.values()):
                        raise ValueError("flat object of strings expected")
                    try:
                        with self.lock:
                            out = self.handle(req)
                    except (KeyError, ValueError) as e:
                        out = {"ok": "0", "reason": f"bad request: {e}"}
                except Exception as e:  # a broken request never stops the desk
                    out = {"ok": "0", "reason": f"bad request: {e}"}
                try:
                    conn.sendall((json.dumps(out) + "\n").encode())
                except OSError:
                    pass


# ---------------------------------------------------------------- the console

def coin_amount(text, currency):
    """'0.01' BTC -> 1000000 satoshi."""
    whole, _, part = text.partition(".")
    decimals = CURRENCIES[currency][1]
    if not (whole or part).isdigit() or len(part) > decimals:
        raise DeskError(f"not an amount of {currency}: {text}")
    return int(whole or 0) * 10**decimals + int((part or "0").ljust(decimals, "0"))


def prime_amount(text):
    """'50000' or '50000.5' P -> micro-units."""
    whole, _, part = text.partition(".")
    if not (whole or part).isdigit() or len(part) > 6:
        raise DeskError(f"not an amount of P: {text}")
    return int(whole or 0) * MICRO + int((part or "0").ljust(6, "0"))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pcdesk.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("--as", dest="as_name", help="root only: act for this operator")
    ap.add_argument("command", nargs="+")
    ap.add_argument("--user")
    ap.add_argument("--role")
    ap.add_argument("--mid")
    ap.add_argument("--spread", type=float)
    ap.add_argument("--max-buy")
    ap.add_argument("--max-sell")
    ap.add_argument("--last", type=int, default=20)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--tx")
    ap.add_argument("--note")
    a = ap.parse_args(argv)
    with open(a.config, "rb") as f:
        cfg = tomllib.load(f)
    chain = WalletChain(cfg) if all(k in cfg for k in ("wallet", "network", "query", "bank")) else None
    desk = Desk(cfg, chain, make_watchers(cfg) if chain else None)
    c = a.command
    try:
        if c == ["serve"]:
            desk.serve()
        elif c[:2] == ["operator", "add"] and len(c) == 3:
            first = desk.db.execute("select count(*) from operators").fetchone()[0] == 0
            op = None if first else desk.operator(a.as_name)
            desk.add_operator(op, c[2], a.user or c[2], a.role or "viewer")
            print(f"operator {c[2]} added as {a.role or 'viewer'}")
        elif c == ["operator", "list"]:
            desk.operator(a.as_name)
            for name, user, role, _ in desk.db.execute("select * from operators order by name"):
                print(f"  {name:12} {role:10} (Unix user {user})")
        elif c[:2] == ["price", "set"] and len(c) == 3:
            op = desk.operator(a.as_name)
            cur = c[2].upper()
            if cur not in CURRENCIES or a.mid is None or a.spread is None or a.max_buy is None or a.max_sell is None:
                raise DeskError("price set BTC|USDT --mid P --spread PCT --max-buy N --max-sell N")
            pending = desk.set_price(op, cur, prime_amount(a.mid), a.spread, coin_amount(a.max_buy, cur), coin_amount(a.max_sell, cur))
            print(f"price move waits for a second operator: approval {pending}" if pending else f"{cur} price set")
        elif c in (["pause"], ["resume"]):
            desk.set_paused(desk.operator(a.as_name), c == ["pause"])
            print("the desk is " + ("paused: no prices, no quotes" if c == ["pause"] else "quoting again"))
        elif c == ["approvals"]:
            desk.operator(a.as_name)
            for row in desk.db.execute("select id, action, detail, requested_by from approvals where status='waiting'"):
                print(f"  {row[0]}: {row[1]} {row[2]} (asked by {row[3]})")
        elif c[:1] in (["approve"], ["reject"]) and len(c) == 2:
            desk.decide(desk.operator(a.as_name), int(c[1]), c[0] == "approve")
            print(f"approval {c[1]} {c[0]}d")
        elif c == ["status"]:
            desk.operator(a.as_name)
            print("desk: " + ("PAUSED" if desk.paused() else "quoting"))
            for name in CURRENCIES:
                buy, sell, mb, ms = desk.sides(name)
                row = desk.db.execute("select mid, spread_bp, set_by from prices where currency=?", (name,)).fetchone()
                if row:
                    unit = 10**CURRENCIES[name][1]
                    print(f"  {name}: mid {row[0] / MICRO:,.6f} P, spread {row[1] / 100:.2f}%: bank buys at {buy / MICRO:,.6f}, "
                          f"sells at {sell / MICRO:,.6f} (up to {mb / unit:g} / {ms / unit:g} {name}); set by {row[2]}")
            waiting = desk.db.execute("select count(*) from approvals where status='waiting'").fetchone()[0]
            print(f"  approvals waiting: {waiting}")
            for row in desk.db.execute("select id, side, other, currency, primes, until from quotes order by at desc limit 5"):
                name, d = BY_NUMBER[row[3]]
                print(f"  quote {row[0][:16]}: customer {row[1]}s {row[2] / 10**d:g} {name} for {row[4] / MICRO:,.6f} P, to height {row[5]}")
        elif c in (["orders"], ["orders", "--all"]) or (c == ["orders"] and a.all):
            desk.operator(a.as_name)
            where = "" if a.all else f"where state in {Desk.OPEN + Desk.ATTENTION}"
            for oid, cur, primes, amount, state, until, note in desk.db.execute(
                    f"select id, currency, primes, amount, state, until, note from orders {where} order by at desc limit 50"):
                name, d = BY_NUMBER[cur]
                flag = " <- needs a person" if state in Desk.ATTENTION else ""
                print(f"  {oid[:16]} {state:10} {amount / 10**d:.{d}f} {name} for {primes / MICRO:,.6f} P, deadline {until}{flag}"
                      + (f"\n{'':19}{note}" if note and flag else ""))
        elif c[:1] == ["order"] and len(c) == 2:
            desk.operator(a.as_name)
            row = desk.db.execute("select * from orders where id like ?", (c[1] + "%",)).fetchone()
            if not row:
                raise DeskError("no such order")
            cols = [d[0] for d in desk.db.execute("select * from orders limit 0").description]
            o = dict(zip(cols, row))
            for k in ("id", "state", "currency", "primes", "amount", "deposit", "until", "customer", "refund_address", "txid",
                      "paid_tx", "note"):
                print(f"  {k:15} {o[k]}")
            if o["state"] in ("waiting", "check", "failed"):
                qf = os.path.join(os.path.dirname(cfg["db"]), f"order-{o['id'][:16]}.quote")
                with open(qf, "w") as f:
                    f.write(o["quote"] + "\n")
                print(f"\n  to pay by hand (your own operations key), then record it with: paid {o['id'][:16]} --tx HASH\n"
                      f"  {cfg.get('wallet', 'primechain-next-wallet')} fx-pay --network {cfg.get('network')} --connect HOST:PORT "
                      f"--key YOUR_OPS_KEY --quote {qf} --to {o['customer']} --other-tx {o['txid']} --order {o['id']}")
        elif c[:1] == ["paid"] and len(c) == 2 and a.tx:
            op = desk.operator(a.as_name)
            oid = desk.db.execute("select id from orders where id like ?", (c[1] + "%",)).fetchone()
            desk.manual_paid(op, oid[0] if oid else c[1], a.tx)
            print("recorded; the desk marks the order paid once the payment is on the chain")
        elif c[:1] == ["resolve"] and len(c) == 2 and a.note:
            op = desk.operator(a.as_name)
            oid = desk.db.execute("select id from orders where id like ?", (c[1] + "%",)).fetchone()
            desk.resolve(op, oid[0] if oid else c[1], a.note)
            print("resolved")
        elif c == ["log"]:
            desk.operator(a.as_name)
            rows = desk.db.execute("select at, who, action, detail from audit order by id desc limit ?", (a.last,)).fetchall()
            for at, who, action, detail in reversed(rows):
                print(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(at))} {who:10} {action:18} {detail}")
        else:
            ap.print_usage()
            return 64
    except DeskError as e:
        print(f"pcdesk: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
