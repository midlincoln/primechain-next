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

Step 2 of the build order: prices and quotes. Orders and the other chains come in steps 3 and 4.
"""
import argparse
import json
import os
import pwd
import socket
import sqlite3
import sys
import time
import tomllib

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
create table if not exists audit (id integer primary key autoincrement, at real not null, who text not null, action text not null,
                                  detail text not null);
"""


class DeskError(Exception):
    pass


class Desk:
    def __init__(self, config):
        self.cfg = config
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
            return {"ok": "0", "reason": "this desk does not take orders yet (reference bank, step 3)"}
        if op == "status":
            return {"ok": "0", "reason": "no such order"}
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

    def serve(self):
        path = self.cfg["socket"]
        if os.path.exists(path):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        os.chmod(path, 0o660)
        s.listen(16)
        print(f"desk: answering on {path}", flush=True)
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
    a = ap.parse_args(argv)
    with open(a.config, "rb") as f:
        cfg = tomllib.load(f)
    desk = Desk(cfg)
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
