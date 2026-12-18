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

Step 4: the customer buys. The order names the customer's address on the other chain; the customer then
locks the primes (FX_TRADE). The desk sees the lock, sends the coins from the hot wallet (`hot_wallet`, a
keys file) and posts FX_FILL; after the dispute window the primes are the bank's. Over the limits a
treasurer sends; if the bank cannot send, or nobody acts before the fill deadline, the desk refunds the
primes (fx-refund). A wrong or late payment of a sale goes back from the hot wallet the same way.

    pcdesk.py --config desk.toml send ID                (treasurer) send a purchase's coins or a refund
    pcdesk.py --config desk.toml hot                    the hot wallet: addresses, balances, what is promised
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
import hotwallet  # noqa: E402
import pcpay  # noqa: E402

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
create table if not exists hot_spent (outpoint text primary key, txid text not null, at real not null);
"""
# Step 4 columns, added to a step 3 database in place.
ORDER_COLUMNS = (("side", "text not null default 'sell'"), ("todo", "text"), ("received", "integer"), ("lock_id", "text"),
                 ("lock_due", "integer"), ("send_tx", "text"), ("send_final", "integer not null default 0"),
                 ("send_misses", "integer not null default 0"), ("fill_tx", "text"), ("refund_tx", "text"))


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

    def locks(self):
        """The bank's open locked FX trades (customers buying), or None if the index cannot be read."""
        code, out, _ = self._run(["fx-orders", "--query", self.cfg["query"], "--bank", self.cfg["bank"], "--json"])
        if code:
            return None
        try:
            return json.loads(out).get("trades", [])
        except ValueError:
            return None

    def _bank_tx(self, args):
        args = args + ["--connect", self.cfg["connect"], "--key", self.cfg["hot_key"], "--yes"]
        if self.cfg.get("hot_passphrase_file"):
            args += ["--passphrase-file", self.cfg["hot_passphrase_file"]]
        code, out, err = self._run(args, timeout=120)
        for line in out.splitlines():
            if line.endswith(": accepted"):
                return line.split()[-2].rstrip(":")
        raise RuntimeError((err or out).strip().splitlines()[-1] if (err or out).strip() else f"exit {code}")

    def fill(self, trade, other_tx):
        return self._bank_tx(["fx-fill", "--bank", self.cfg["bank"], "--trade", trade, "--other-tx", other_tx])

    def refund(self, trade):
        return self._bank_tx(["fx-refund", "--bank", self.cfg["bank"], "--trade", trade])

    def tx_state(self, h):
        code, out, _ = self._run(["tx", "--hash", h, "--query", self.cfg["query"], "--json"])
        try:
            return json.loads(out).get("state", "unknown")
        except ValueError:
            return "unknown"


def make_hot(cfg):
    if not cfg.get("hot_wallet"):
        return None
    return hotwallet.HotWallet(cfg["hot_wallet"], cfg.get("btc", {}).get("api", pcpay.SIGNET), cfg.get("usdt", {}).get("api", pcpay.NILE),
                               cfg.get("usdt", {}).get("contract", pcpay.NILE_USDT))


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
    def __init__(self, config, chain=None, watchers=None, hot=None):
        self.cfg = config
        self.chain = chain
        self.watchers = watchers or {}
        self.hot = hot
        self.lock = Desk.LOCK
        self.db = sqlite3.connect(config["db"], isolation_level=None)
        self.db.execute("pragma journal_mode=wal")
        self.db.executescript(SCHEMA)
        have = {r[1] for r in self.db.execute("pragma table_info(orders)")}
        for name, kind in ORDER_COLUMNS:
            if name not in have:
                self.db.execute(f"alter table orders add column {name} {kind}")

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
        if action in ("fx-pay", "fx-send"):
            self.need(op, "treasurer")
            o = self.row(detail["order"])
            if o["state"] != "approval":
                raise DeskError(f"the order is {o['state']} now; nothing to decide")
            if approve:
                note = ("approved: another treasurer pays by hand" if action == "fx-pay"
                        else f"approved: another treasurer sends with: send {o['id'][:16]}")
                self.set_state(o["id"], "waiting", who=op[0], note=note)
            elif o["side"] == "buy":
                self.set_state(o["id"], "cancel", who=op[0], note="not approved: the desk refunds the primes")
            else:
                self.set_state(o["id"], "check", who=op[0], note="not approved: a person decides")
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

    # ------------------------------------------------------------ orders
    # The customer sells (step 3): ordered -> seen (paid before the deadline) -> confirmed -> paying -> submitted -> paid.
    #   A wrong or late payment is refunded from the hot wallet (step 4): sending -> refunded.
    # The customer buys (step 4): ordered (the bank waits for the lock) -> locked -> sending -> sent -> filling -> filled -> done.
    #   If the bank cannot send: cancel -> refunding -> refunded (the primes go back on our chain).
    # A person is needed for: late, wrong (over the limits), waiting, approval, check, failed, disputed.
    # `todo` says what a person's `send` does: pay (primes, step 3), send (coins, a purchase), refund (coins back).
    OPEN = ("ordered", "seen", "confirmed", "approval", "waiting", "paying", "submitted", "locked", "sending", "sent", "filling",
            "cancel", "refunding", "filled")
    ATTENTION = ("late", "wrong", "check", "failed", "approval", "waiting", "disputed")
    AUTO_DONE = ("paying", "submitted", "paid", "sending", "sent", "filling", "filled", "done", "refunded")

    def set_state(self, oid, state, who="service", **fields):
        cols = "".join(f", {k}=?" for k in fields)
        self.db.execute(f"update orders set state=?, updated=?{cols} where id=?", (state, time.time(), *fields.values(), oid))
        self.log(who, "order-" + state, {"order": oid, **{k: v for k, v in fields.items() if v is not None}})

    def row(self, oid):
        cur = self.db.execute("select * from orders where id=?", (oid,))
        r = cur.fetchone()
        return dict(zip([d[0] for d in cur.description], r)) if r else None

    def order(self, quote_id, customer, other_address, height):
        q = self.db.execute("select currency, side, primes, other, until, quote from quotes where id=?", (quote_id,)).fetchone()
        if not q:
            return {"ok": "0", "reason": "this desk did not give that quote"}
        currency, side, primes, other, until, quote = q
        if height > until:
            return {"ok": "0", "reason": "the quote expired; ask for a new one"}
        if self.paused():
            return {"ok": "0", "reason": "the desk is paused"}
        if not customer.startswith(("pcpq1_", "pchy2_")) or len(customer) > 128 or not other_address or len(other_address) > 128:
            return {"ok": "0", "reason": "an order names the customer's prime address and their address on the other chain"}
        if self.db.execute("select 1 from orders where quote_id=?", (quote_id,)).fetchone():
            return {"ok": "0", "reason": "this quote already has an order"}
        name = BY_NUMBER[currency][0]
        try:
            (pcpay.script_for if name == "BTC" else pcpay.tron_hex)(other_address)
        except ValueError as e:
            return {"ok": "0", "reason": f"the {'refund' if side == 'sell' else 'receiving'} address: {e}"}
        why = self.position_room(name, other if side == "sell" else -other)
        if why:
            return {"ok": "0", "reason": why}
        cfg = self.cfg.get(name.lower(), {})
        index = None
        if side == "buy":
            if not self.hot or not self.hot.addresses()[name]:
                return {"ok": "0", "reason": f"this desk sells no {name} yet"}
            try:
                room = self.hot.balance(name) - self.committed(currency)
            except Exception:
                return {"ok": "0", "reason": "the desk cannot read its wallet; try again shortly"}
            if room < other + (self.cfg.get("btc", {}).get("fee_reserve", 2000) if name == "BTC" else 0):
                return {"ok": "0", "reason": f"the bank cannot send that much {name} now; try a smaller amount"}
            # The customer locks the primes next; the lock must be in a block by this height.
            deposit, amount, deadline = "", other, until + int(self.cfg.get("lock_blocks", 20))
        elif name == "BTC":
            if "xpub" not in cfg:
                return {"ok": "0", "reason": "this desk takes no BTC yet"}
            index = int((self.db.execute("select value from state where key='btc_next'").fetchone() or ("0",))[0])
            self.db.execute("insert or replace into state values ('btc_next', ?)", (str(index + 1),))
            deposit, amount = btcaddr.receive_address(cfg["xpub"], index, cfg.get("hrp")), other
            deadline = height + int(cfg.get("deadline_blocks", 1200))
        else:
            if "address" not in cfg:
                return {"ok": "0", "reason": "this desk takes no USDT yet"}
            taken = {r[0] for r in self.db.execute(
                "select amount from orders where side='sell' and currency=? and state in ('ordered','seen')", (currency,))}
            offsets = [o for o in range(1, 1000) if other - o > 0 and other - o not in taken]
            if not offsets:
                return {"ok": "0", "reason": "too many open USDT orders; try again shortly"}
            deposit, amount = cfg["address"], other - offsets[0]
            deadline = height + int(cfg.get("deadline_blocks", 1200))
        oid = os.urandom(32).hex()
        now = time.time()
        self.db.execute("insert into orders (id, quote_id, quote, currency, primes, other, customer, refund_address, deposit, amount,"
                        " btc_index, until, state, at, updated, side) values (?,?,?,?,?,?,?,?,?,?,?,?,'ordered',?,?,?)",
                        (oid, quote_id, quote, currency, primes, other, customer, other_address, deposit, amount, index, deadline, now, now,
                         side))
        self.log("service", "order", {"order": oid, "side": side, "quote": quote_id, "currency": name, "primes": primes, "amount": amount,
                                      "deposit": deposit, "until": deadline})
        return {"ok": "1", "order": oid, "deposit": deposit, "amount": str(amount), "until": str(deadline)}

    def committed(self, currency):
        """Coins the hot wallet has promised to open purchases but not sent yet."""
        return sum(r[0] for r in self.db.execute(
            "select amount from orders where side='buy' and currency=? and state in ('ordered','locked','waiting','approval','sending')",
            (currency,)))

    def position_room(self, name, extra):
        """Why an order moving the position by `extra` (positive: the bank buys) would break the chain's 20% limit, or ''."""
        if not self.chain:
            return ""
        number, decimals = CURRENCIES[name]
        pos = self.chain.position(name)  # (bought - sold, price per coin in micro-P or None, capital in micro-P)
        if pos is None:
            return "the desk cannot read the bank's position; try again shortly"
        net, price, capital = pos
        pending = sum((r[0] if r[1] == "sell" else -r[0]) for r in self.db.execute(
            f"select other, side from orders where currency=? and state in {self.OPEN + ('waiting', 'approval')}", (number,)))
        total = abs(net + pending + extra)
        if price is None:
            cap = 10**8 if name == "BTC" else 10**11  # parameters 75 and 76: the open position before any price
            return "" if total <= cap else f"the bank's {name} position is full; try a smaller amount"
        return "" if total * price // 10**decimals <= capital * 2000 // 10000 else f"the bank's {name} position is full; try a smaller amount"

    def limits(self):
        lim = self.cfg.get("limits", {})
        return (int(float(lim.get("auto_trade", 20)) * MICRO), int(float(lim.get("auto_day", 200)) * MICRO),
                int(float(lim.get("second_approval", 100)) * MICRO))

    def auto_ok(self, value):
        auto_trade, auto_day, _ = self.limits()
        day = sum(r[0] for r in self.db.execute(
            f"select primes from orders where paid_auto=1 and state in {self.AUTO_DONE} and updated > ?", (time.time() - 86400,)))
        return value <= auto_trade and day + value <= auto_day

    def for_a_person(self, oid, todo, value, why):
        """Over the automatic limits: a treasurer acts; above the second-approval limit another operator approves first."""
        _, _, second = self.limits()
        if value > second:
            self.request_approval(("service", "service"), "fx-pay" if todo == "pay" else "fx-send", {"order": oid, "primes": value})
            self.set_state(oid, "approval", todo=todo, note=f"{why}: an operator approves, then another treasurer acts")
        else:
            self.set_state(oid, "waiting", todo=todo,
                           note=f"{why}: a treasurer " + ("pays by hand" if todo == "pay" else f"sends with: send {oid[:16]}"))
        return 1

    def watch_once(self):
        """One pass over the open orders. Returns the number of state changes."""
        height = self.chain.height()
        if height is None:
            return 0
        changes = self.watch_sells(height)
        changes += self.watch_buys(height)
        changes += self.watch_sends()
        return changes

    def watch_sells(self, height):
        changes = 0
        usdt_cache = {}
        claimed = {r[0] for r in self.db.execute("select txid from orders where side='sell' and txid is not null")}
        rows = self.db.execute("select id, currency, deposit, amount, until, state, txid, primes, paid_tx, other from orders "
                               "where side='sell' and state in ('ordered','seen','confirmed','paying','submitted','sending')").fetchall()
        for oid, currency, deposit, amount, until, state, txid, primes, paid_tx, other in rows:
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
                        self.set_state(oid, "wrong", txid=first, received=total,
                                       note=f"received {total} in {len(pays)} payment(s), expected {amount}")
                    elif height > until:
                        self.set_state(oid, "late", txid=first, seen_height=height, received=total)
                    else:
                        self.set_state(oid, "seen", txid=first, seen_height=height)
                    changes += 1
                    st = self.db.execute("select state from orders where id=?", (oid,)).fetchone()[0]
                    if st in ("wrong", "late"):
                        changes += self.decide_refund(oid, name, total, primes, other)
                    if st != "seen":
                        continue
                    state, txid = "seen", first
                    pays = [p for p in pays if p.txid == first]
                if state == "seen" and any(p.txid == txid and p.final for p in pays):
                    self.set_state(oid, "confirmed")
                    changes += 1
                    state = "confirmed"
            if state == "confirmed":
                changes += self.decide_payment(oid, primes)
            elif state in ("paying", "sending"):
                # Recorded before the wallet ran and never finished: whether it paid is for a person to check.
                self.set_state(oid, "check", note=f"restarted while {state}: check before acting again")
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

    def refund_amount(self, name, received):
        """A wrong or late payment goes back minus a network fee allowance (BTC); USDT goes back whole (the bank pays the TRX)."""
        return received - int(self.cfg.get("btc", {}).get("refund_fee", 200)) if name == "BTC" else received

    def decide_refund(self, oid, name, received, primes, other):
        """A wrong or late payment: the hot wallet sends it back up to the limits; above them a person does."""
        value = received * primes // other if other else 0
        if self.refund_amount(name, received) <= 0:
            self.set_state(oid, "wrong", note="too small to refund (less than the network fee)")
            return 1
        if self.hot and self.hot.addresses()[name] and self.auto_ok(value):
            return self.send(oid, "refund")
        if value > self.limits()[2]:
            return self.for_a_person(oid, "refund", value, "a refund over the second-approval limit")
        # The order keeps its state (wrong, late): a treasurer sends the refund, or resolves it by hand.
        st, note = self.db.execute("select state, note from orders where id=?", (oid,)).fetchone()
        why = "over the automatic limits" if self.hot else "no hot wallet"
        self.set_state(oid, st, todo="refund", note=(note + "; " if note else "") + f"refund ({why}): send {oid[:16]}, or resolve")
        return 1

    def decide_payment(self, oid, primes):
        if self.chain and self.auto_ok(primes):
            return self.pay(oid)
        return self.for_a_person(oid, "pay", primes, "over the automatic limits")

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

    def send(self, oid, todo, who="service"):
        """Coins out of the hot wallet: a purchase (todo send) or a refund (todo refund). `sending` is written before
        the broadcast, so a restart never sends twice."""
        o = self.row(oid)
        name = BY_NUMBER[o["currency"]][0]
        amount = o["amount"] if todo == "send" else self.refund_amount(name, o["received"])
        self.set_state(oid, "sending", who=who, todo=todo, paid_auto=1 if who == "service" else 0)
        try:
            spent_before = [tuple(r[0].split(":")) for r in self.db.execute("select outpoint from hot_spent")]
            txid, spent = self.hot.send(name, o["refund_address"], amount, exclude=[(t, int(v)) for t, v in spent_before])
        except Exception as e:
            # Nothing reached the network unless the error came after the broadcast; a person checks either way.
            self.set_state(oid, "failed", who=who, note=f"the hot wallet did not send: {str(e)[:200]}")
            return 1
        for t, v in spent:
            self.db.execute("insert or replace into hot_spent values (?,?,?)", (f"{t}:{v}", txid, time.time()))
        self.db.execute("delete from hot_spent where at < ?", (time.time() - 7 * 86400,))
        self.set_state(oid, "sent" if todo == "send" else "refunded", who=who, send_tx=txid)
        return 1

    def watch_buys(self, height):
        changes = 0
        margin = int(self.cfg.get("fill_margin", 40))
        fill_blocks = int(self.cfg.get("fill_blocks", 240))  # parameter 72: blocks from a lock to the fill deadline
        open_buys = self.db.execute("select count(*) from orders where side='buy' and state in "
                                    "('ordered','locked','waiting','approval','sent','filling','cancel','refunding','filled')").fetchone()[0]
        locks = self.chain.locks() if open_buys or self.db.execute("select 1 from quotes where side='buy' limit 1").fetchone() else []
        if locks is None:
            return 0
        by_id = {l["id"]: l for l in locks}
        known = {r[0] for r in self.db.execute("select lock_id from orders where lock_id is not null")}
        for l in locks:
            if l["id"] in known or l.get("stage") != "to fill":
                continue
            q = self.db.execute("select id, side, currency, primes, other from quotes where id=?", (l.get("quote", ""),)).fetchone()
            if not q:
                continue  # not this desk's quote (a hand-made drill quote): for a person
            o = self.db.execute("select id, customer, until, state from orders where quote_id=? and side='buy'", (q[0],)).fetchone()
            why = ""
            if not o:
                why = "a lock with no order"
            elif o[3] != "ordered":
                why = "a second lock for the same order"
            elif o[1] != l["customer"]:
                why = "locked by another address than the order's"
            elif int(l["deadline"]) - fill_blocks > o[2]:
                why = "locked after the order's deadline"
            if why:  # the bank refunds the primes
                oid = os.urandom(32).hex()
                now = time.time()
                self.db.execute("insert into orders (id, quote_id, quote, currency, primes, other, customer, refund_address, deposit,"
                                " amount, until, state, at, updated, side, lock_id, lock_due, note) values"
                                " (?,?,'',?,?,?,?,'','',?,?,'cancel',?,?,'buy',?,?,?)",
                                (oid, "lock:" + l["id"], q[2], q[3], q[4], l["customer"], q[4], height, now, now, l["id"], int(l["deadline"]),
                                 why))
                self.log("service", "order-cancel", {"order": oid, "lock": l["id"], "note": why})
            else:
                self.set_state(o[0], "locked", lock_id=l["id"], lock_due=int(l["deadline"]))
            changes += 1
        rows = self.db.execute("select id, currency, amount, until, state, primes, lock_id, lock_due, send_tx, fill_tx, refund_tx "
                               "from orders where side='buy' and state in "
                               "('ordered','locked','waiting','approval','sending','sent','filling','cancel','refunding','filled')").fetchall()
        for oid, currency, amount, until, state, primes, lock_id, lock_due, send_tx, fill_tx, refund_tx in rows:
            name = BY_NUMBER[currency][0]
            if state == "ordered":
                if height > until:
                    self.set_state(oid, "expired", note="no lock arrived")
                    changes += 1
            elif state == "locked":
                if height >= lock_due - margin:
                    self.set_state(oid, "cancel", note="too close to the fill deadline")
                else:
                    try:
                        room = self.hot.balance(name) - self.committed(currency) + amount
                    except Exception as e:
                        self.log("service", "watch-error", {"order": oid, "error": str(e)[:200]})
                        continue
                    if room < amount:
                        self.set_state(oid, "cancel", note="the hot wallet cannot cover it")
                    elif self.auto_ok(primes):
                        self.send(oid, "send")
                    else:
                        self.for_a_person(oid, "send", primes, "over the automatic limits")
                changes += 1
            elif state in ("waiting", "approval"):
                if height >= lock_due - margin:  # nobody acted in time: the customer gets the primes back now
                    self.db.execute("update approvals set status='expired', decided_at=? where status='waiting' and detail like ?",
                                    (time.time(), f'%"{oid}"%'))
                    self.set_state(oid, "cancel", note="no person acted before the fill deadline")
                    changes += 1
            elif state == "sending":
                self.set_state(oid, "check", note="restarted while sending: check the hot wallet before sending again")
                changes += 1
            elif state == "sent":
                try:
                    h = self.chain.fill(lock_id, send_tx)
                    self.set_state(oid, "filling", fill_tx=h)
                except Exception as e:
                    self.set_state(oid, "check", note=f"coins sent but the fill was not posted: {str(e)[:200]}")
                changes += 1
            elif state == "filling":
                st = self.chain.tx_state(fill_tx)
                if st == "included":
                    self.set_state(oid, "filled")
                    changes += 1
                elif st == "refused":
                    self.set_state(oid, "check", note="coins sent but the chain refused the fill")
                    changes += 1
            elif state == "cancel":
                if lock_id not in by_id:
                    self.set_state(oid, "check", note="the lock is gone (the deadline passed?): check before refunding")
                else:
                    try:
                        self.set_state(oid, "refunding", refund_tx=self.chain.refund(lock_id))
                    except Exception as e:
                        self.set_state(oid, "failed", note=f"the refund was not posted: {str(e)[:200]}")
                changes += 1
            elif state == "refunding":
                st = self.chain.tx_state(refund_tx)
                if st == "included":
                    self.set_state(oid, "refunded")
                    changes += 1
                elif st == "refused":
                    self.set_state(oid, "failed", note="the chain refused the refund")
                    changes += 1
            elif state == "filled":
                lk = by_id.get(lock_id)
                if lk is None:
                    self.set_state(oid, "done")  # the dispute window ended: the primes are the bank's
                    changes += 1
                elif lk.get("stage") == "disputed":
                    self.set_state(oid, "disputed", note="the customer disputes the fill")
                    changes += 1
        return changes

    def watch_sends(self):
        """The hot wallet's own sends: a send the network drops goes to a person, never to an automatic resend."""
        changes = 0
        if not self.hot:
            return 0
        for oid, currency, send_tx, misses, state in self.db.execute(
                "select id, currency, send_tx, send_misses, state from orders where send_tx is not null and send_final=0 "
                "and state not in ('check','failed')").fetchall():
            try:
                st = self.hot.tx_state(BY_NUMBER[currency][0], send_tx)
            except Exception:
                continue
            if st == "final":
                self.db.execute("update orders set send_final=1 where id=?", (oid,))
                self.log("service", "send-final", {"order": oid, "tx": send_tx})
            elif st == "failed":
                self.set_state(oid, "check", note=f"our send {send_tx} failed on the other chain (was {state})")
                changes += 1
            elif st == "missing":
                if misses + 1 >= 3:
                    self.set_state(oid, "check", note=f"the network does not know our send {send_tx} (was {state})")
                    changes += 1
                else:
                    self.db.execute("update orders set send_misses=? where id=?", (misses + 1, oid))
        return changes

    def approved_by(self, oid):
        r = self.db.execute("select decided_by from approvals where action in ('fx-pay','fx-send') and status='approved' and detail like ?",
                            (f'%"{oid}"%',)).fetchone()
        return r[0] if r else None

    def manual_paid(self, op, oid, tx):
        self.need(op, "treasurer")
        row = self.db.execute("select state, side, todo from orders where id=?", (oid,)).fetchone()
        if not row or row[0] not in ("waiting", "approval", "check", "failed") or row[1] != "sell" or row[2] == "refund":
            raise DeskError("no sale waiting to be paid by hand: " + oid)
        if row[0] == "approval":
            raise DeskError("this order needs a second operator's approval first (approvals, approve ID)")
        if self.approved_by(oid) == op[0]:
            raise DeskError("the operator who approved may not also pay: another treasurer pays")
        self.set_state(oid, "submitted", who=op[0], paid_tx=tx)

    def manual_send(self, op, oid):
        """A treasurer sends what the desk would not send alone: a purchase's coins, or a refund."""
        self.need(op, "treasurer")
        o = self.row(oid)
        if not o or o["state"] not in ("waiting", "wrong", "late") or o["todo"] not in ("send", "refund"):
            raise DeskError("no order waiting for coins to be sent: " + oid)
        if not self.hot:
            raise DeskError("this desk has no hot wallet (hot_wallet in the config)")
        if self.approved_by(oid) == op[0]:
            raise DeskError("the operator who approved may not also send: another treasurer sends")
        if o["todo"] == "send":
            height = self.chain.height() if self.chain else None
            if height is None or height >= o["lock_due"] - 10:
                raise DeskError("too close to the fill deadline: the desk refunds the primes instead")
        self.send(oid, o["todo"], who=op[0])
        o = self.row(oid)
        if o["state"] == "failed":
            raise DeskError(o["note"])
        return o

    def resolve(self, op, oid, note):
        self.need(op, "treasurer")
        row = self.db.execute("select state from orders where id=?", (oid,)).fetchone()
        if not row or row[0] not in ("late", "wrong", "expired", "check", "failed", "waiting", "disputed"):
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
            o = self.row(req["order"])
            if not o:
                return {"ok": "0", "reason": "no such order"}
            # Our chain's transaction: the bank's payment (sale), its fill (purchase) or its refund of the primes.
            prime_tx = o["paid_tx"] or o["fill_tx"] or (o["refund_tx"] if o["side"] == "buy" else None)
            return {"ok": "1", "state": o["state"], "other_tx": o["send_tx"] or o["txid"] or "", "prime_tx": prime_tx or ""}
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
        me = Desk(self.cfg, self.chain, self.watchers, self.hot)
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
    desk = Desk(cfg, chain, make_watchers(cfg) if chain else None, make_hot(cfg))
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
            for oid, side, cur, primes, amount, state, until, note in desk.db.execute(
                    f"select id, side, currency, primes, amount, state, until, note from orders {where} order by at desc limit 50"):
                name, d = BY_NUMBER[cur]
                flag = " <- needs a person" if state in Desk.ATTENTION else ""
                print(f"  {oid[:16]} {side:4} {state:10} {amount / 10**d:.{d}f} {name} for {primes / MICRO:,.6f} P, deadline {until}{flag}"
                      + (f"\n{'':24}{note}" if note and flag else ""))
        elif c[:1] == ["order"] and len(c) == 2:
            desk.operator(a.as_name)
            row = desk.db.execute("select * from orders where id like ?", (c[1] + "%",)).fetchone()
            if not row:
                raise DeskError("no such order")
            cols = [d[0] for d in desk.db.execute("select * from orders limit 0").description]
            o = dict(zip(cols, row))
            label = {"refund_address": "other_address"}
            for k in ("id", "side", "state", "todo", "currency", "primes", "amount", "deposit", "until", "customer", "refund_address",
                      "txid", "received", "paid_tx", "lock_id", "lock_due", "send_tx", "send_final", "fill_tx", "refund_tx", "note"):
                if o.get(k) not in (None, "") or k in ("id", "state"):
                    print(f"  {label.get(k, k):15} {o[k]}")
            if o["todo"] in ("send", "refund") and o["state"] in ("waiting", "wrong", "late"):
                print(f"\n  a treasurer sends it from the hot wallet with: send {o['id'][:16]}")
            elif o["side"] == "sell" and o["todo"] != "refund" and o["state"] in ("waiting", "check", "failed"):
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
        elif c[:1] == ["send"] and len(c) == 2:
            op = desk.operator(a.as_name)
            oid = desk.db.execute("select id from orders where id like ?", (c[1] + "%",)).fetchone()
            o = desk.manual_send(op, oid[0] if oid else c[1])
            print(f"sent: {o['send_tx']}" + ("; the desk posts the fill on our chain" if o["side"] == "buy" else " (the refund)"))
        elif c == ["hot"]:
            desk.operator(a.as_name)
            if not desk.hot:
                raise DeskError("this desk has no hot wallet (hot_wallet in the config)")
            for name, addr in desk.hot.addresses().items():
                if addr:
                    d = CURRENCIES[name][1]
                    bal = desk.hot.balance(name)
                    owed = desk.committed(CURRENCIES[name][0])
                    print(f"  {name:5} {addr}: {bal / 10**d:.{d}f} ({owed / 10**d:.{d}f} promised to open purchases)")
            if desk.hot.tron_key:
                trx, usdt, active = pcpay.tron_balance(desk.hot.tron_key, desk.hot.tron_api, desk.hot.contract)
                print(f"        TRX for fees: {trx / 1e6:.6f}" + ("" if active else " (not active: send it TRX)"))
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
