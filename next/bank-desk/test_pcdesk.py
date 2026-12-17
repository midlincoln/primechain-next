#!/usr/bin/env python3
"""Tests for the reference bank desk (pcdesk.py). Run: python3 -m unittest next/bank-desk/test_pcdesk.py"""
import json
import os
import pwd
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcdesk  # noqa: E402
import chains  # noqa: E402

ME = pwd.getpwuid(os.getuid()).pw_name


class DeskTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cfg = {"db": os.path.join(self.dir.name, "desk.db"), "socket": os.path.join(self.dir.name, "desk.sock"),
                    "quote_blocks": 8, "prices_blocks": 40, "approval_move_pct": 10}
        self.desk = pcdesk.Desk(self.cfg)
        self.desk.add_operator(None, "alice", ME, "admin")
        self.alice = ("alice", "admin")
        self.desk.add_operator(self.alice, "bob", "bob-unix", "dealer")
        self.desk.add_operator(self.alice, "vic", "vic-unix", "viewer")
        self.bob, self.vic = ("bob", "dealer"), ("vic", "viewer")
        # 50,000 P per BTC, 2% spread: the bank buys at 49,500 and sells at 50,500.
        self.desk.set_price(self.bob, "BTC", 50_000 * pcdesk.MICRO, 2.0, 1_000_000, 500_000)

    def tearDown(self):
        self.desk.db.close()
        self.dir.cleanup()

    def test_roles(self):
        self.assertEqual(self.desk.operator(), ("alice", "admin"))  # the Unix user maps to an operator
        with self.assertRaises(pcdesk.DeskError):
            self.desk.set_price(self.vic, "BTC", 1, 1.0, 1, 1)  # a viewer cannot set prices
        with self.assertRaises(pcdesk.DeskError):
            self.desk.add_operator(self.bob, "eve", "eve-unix", "admin")  # only an admin adds operators
        with self.assertRaises(pcdesk.DeskError):
            self.desk.set_paused(self.vic, True)

    def test_sides_and_quotes(self):
        self.assertEqual(self.desk.sides("BTC"), (49_500 * pcdesk.MICRO, 50_500 * pcdesk.MICRO, 1_000_000, 500_000))
        # The customer buys 0.001 BTC (100,000 sat): pays 50.5 P.
        q = self.desk.quote(1, "buy", 0, 100_000)
        self.assertEqual((q["ok"], q["primes"], q["other"]), ("1", str(50_500_000), "100000"))
        # The customer sells 0.001 BTC: gets 49.5 P.
        q = self.desk.quote(1, "sell", 0, 100_000)
        self.assertEqual((q["primes"], q["other"]), (str(49_500_000), "100000"))
        # By primes, rounded in the bank's favour: 1 P buys floor(1e6 * 1e8 / 50.5e9) sat; selling needs the ceiling.
        self.assertEqual(self.desk.quote(1, "buy", pcdesk.MICRO, 0)["other"], str(10**6 * 10**8 // (50_500 * 10**6)))
        self.assertEqual(self.desk.quote(1, "sell", pcdesk.MICRO, 0)["other"], str(-(-10**6 * 10**8 // (49_500 * 10**6))))
        # Limits, closed sides, the pause.
        self.assertEqual(self.desk.quote(1, "buy", 0, 600_000)["ok"], "0")  # over max_sell
        self.assertEqual(self.desk.quote(2, "buy", 0, 1_000_000)["ok"], "0")  # no USDT price
        self.desk.set_paused(self.bob, True)
        self.assertEqual(self.desk.quote(1, "buy", 0, 100_000)["ok"], "0")
        self.assertEqual(self.desk.handle({"op": "prices"})["lines"], "0")

    def test_four_eyes(self):
        # A move over 10% waits for a second operator; the asker cannot approve it; a viewer cannot either.
        pending = self.desk.set_price(self.bob, "BTC", 60_000 * pcdesk.MICRO, 2.0, 1_000_000, 500_000)
        self.assertIsNotNone(pending)
        self.assertEqual(self.desk.sides("BTC")[0], 49_500 * pcdesk.MICRO)  # unchanged while waiting
        with self.assertRaises(pcdesk.DeskError):
            self.desk.decide(self.bob, pending, True)
        with self.assertRaises(pcdesk.DeskError):
            self.desk.decide(self.vic, pending, True)
        self.desk.decide(self.alice, pending, True)
        self.assertEqual(self.desk.sides("BTC")[0], 59_400 * pcdesk.MICRO)
        # A small move applies at once.
        self.assertIsNone(self.desk.set_price(self.bob, "BTC", 61_000 * pcdesk.MICRO, 2.0, 1_000_000, 500_000))
        actions = [r[0] for r in self.desk.db.execute("select action from audit order by id")]
        for a in ("operator-add", "price-set", "approval-requested", "approved"):
            self.assertIn(a, actions)

    def test_socket(self):
        t = threading.Thread(target=self.desk_in_thread, daemon=True)
        t.start()
        for _ in range(50):
            if os.path.exists(self.cfg["socket"]):
                break
            time.sleep(0.05)

        def ask(req):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(self.cfg["socket"])
            s.sendall((json.dumps(req) + "\n").encode() if isinstance(req, dict) else req)
            out = b""
            while b"\n" not in out:
                out += s.recv(4096)
            s.close()
            return json.loads(out)

        p = ask({"op": "prices"})
        self.assertEqual((p["lines"], p["currency0"], p["bank_buys0"]), ("1", "1", str(49_500 * pcdesk.MICRO)))
        q = ask({"op": "quote", "currency": "1", "side": "buy", "primes": "0", "other": "100000"})
        self.assertEqual(q["primes"], str(50_500_000))
        self.assertEqual(ask({"op": "quoted", "id": "ab" * 32, "quote": "00", "currency": "1", "side": "buy", "primes": "1",
                              "other": "1", "until": "9"})["ok"], "1")
        self.assertEqual(ask({"op": "order", "quote_id": "x", "customer": "c", "other_address": "a"})["ok"], "0")
        self.assertEqual(ask(b"not json\n")["ok"], "0")  # a broken request is refused, the desk keeps running
        self.assertEqual(ask({"op": "prices"})["ok"], "1")

    def desk_in_thread(self):
        pcdesk.Desk(self.cfg).serve()


ZPUB = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"


class FakeChain:
    def __init__(self):
        self.h, self.paid, self.states, self.fail = 100, [], {}, False

    def height(self):
        return self.h

    def position(self, name):
        return 0, None, 1000 * pcdesk.MICRO

    def pay(self, quote, customer, txid, order):
        if self.fail:
            raise RuntimeError("no connection")
        h = f"{len(self.paid):064x}"
        self.paid.append((customer, txid, order))
        self.states[h] = "pending"
        return h

    def tx_state(self, h):
        return self.states.get(h, "unknown")


class FakeWatcher:
    def __init__(self):
        self.by_address = {}

    def payments(self, address):
        return self.by_address.get(address, [])


class OrderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cfg = {"db": os.path.join(self.dir.name, "desk.db"), "socket": os.path.join(self.dir.name, "desk.sock"),
                    "btc": {"xpub": ZPUB, "hrp": "tb", "deadline_blocks": 50}, "usdt": {"address": "TBANK", "deadline_blocks": 20},
                    "limits": {"auto_trade": 20, "auto_day": 30, "second_approval": 100}}
        self.chain, self.btc, self.usdt = FakeChain(), FakeWatcher(), FakeWatcher()
        self.desk = pcdesk.Desk(self.cfg, self.chain, {"BTC": self.btc, "USDT": self.usdt})
        self.desk.add_operator(None, "alice", ME, "admin")
        self.desk.add_operator(("alice", "admin"), "tina", "tina-unix", "treasurer")
        self.desk.add_operator(("alice", "admin"), "tom", "tom-unix", "treasurer")
        self.desk.set_price(("alice", "admin"), "BTC", 50_000 * pcdesk.MICRO, 2.0, 10**8, 10**8)
        self.desk.set_price(("alice", "admin"), "USDT", pcdesk.MICRO // 2, 2.0, 10**12, 10**12)
        self.n = 0

    def tearDown(self):
        self.desk.db.close()
        self.dir.cleanup()

    def quote(self, currency, primes, other, until=200):
        self.n += 1
        qid = f"{self.n:064x}"
        self.desk.handle({"op": "quoted", "id": qid, "quote": "ab" * 10, "currency": str(currency), "side": "sell",
                          "primes": str(primes), "other": str(other), "until": str(until)})
        return qid

    def order(self, qid):
        a = self.desk.handle({"op": "order", "quote_id": qid, "customer": "pchy2_customer", "other_address": "tb1qrefund",
                              "height": str(self.chain.h)})
        self.assertEqual(a["ok"], "1", a)
        return a

    def state(self, oid):
        return self.desk.db.execute("select state from orders where id=?", (oid,)).fetchone()[0]

    def test_btc_sale_paid_automatically(self):
        a = self.order(self.quote(1, 10 * pcdesk.MICRO, 20_000))
        self.assertEqual(a["deposit"], "tb1qcr8te4kr609gcawutmrza0j4xv80jy8zmfp6l0")  # index 0 of the BIP84 vector
        self.assertEqual((a["amount"], a["until"]), ("20000", "150"))
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "ordered")
        self.btc.by_address[a["deposit"]] = [chains.Payment("aa" * 32, 20_000, 0, False)]
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "seen")
        self.btc.by_address[a["deposit"]] = [chains.Payment("aa" * 32, 20_000, 1, True)]
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "submitted")
        self.assertEqual(self.chain.paid, [("pchy2_customer", "aa" * 32, a["order"])])
        self.chain.states[f"{0:064x}"] = "included"
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "paid")
        st = self.desk.handle({"op": "status", "order": a["order"]})
        self.assertEqual((st["state"], st["other_tx"], st["prime_tx"]), ("paid", "aa" * 32, f"{0:064x}"))
        # The next order gets the next address; the same quote cannot be ordered twice.
        b = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        self.assertNotEqual(b["deposit"], a["deposit"])
        self.assertEqual(self.desk.handle({"op": "order", "quote_id": f"{1:064x}", "customer": "pchy2_c", "other_address": "x",
                                           "height": "100"})["ok"], "0")

    def test_limits_and_two_people(self):
        # 25 P: over the automatic 20 P -> waits for a treasurer, who pays by hand.
        a = self.order(self.quote(1, 25 * pcdesk.MICRO, 50_000))
        self.btc.by_address[a["deposit"]] = [chains.Payment("bb" * 32, 50_000, 1, True)]
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "waiting")
        self.assertEqual(self.chain.paid, [])
        self.desk.manual_paid(("tina", "treasurer"), a["order"], "cc" * 32)
        self.chain.states["cc" * 32] = "included"
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "paid")
        # 150 P: over the second limit -> approval by one treasurer, paid by another.
        b = self.order(self.quote(1, 150 * pcdesk.MICRO, 300_000))
        self.btc.by_address[b["deposit"]] = [chains.Payment("dd" * 32, 300_000, 1, True)]
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "approval")
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_paid(("tina", "treasurer"), b["order"], "ee" * 32)  # not approved yet
        aid = self.desk.db.execute("select id from approvals where action='fx-pay'").fetchone()[0]
        self.desk.decide(("tina", "treasurer"), aid, True)
        self.assertEqual(self.state(b["order"]), "waiting")
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_paid(("tina", "treasurer"), b["order"], "ee" * 32)  # the approver may not pay
        self.desk.manual_paid(("tom", "treasurer"), b["order"], "ee" * 32)
        self.assertEqual(self.state(b["order"]), "submitted")
        # The daily automatic limit (30 P): 15 P is paid, the next 16 P waits.
        c = self.order(self.quote(1, 15 * pcdesk.MICRO, 30_000))
        d = self.order(self.quote(1, 16 * pcdesk.MICRO, 32_000))
        self.btc.by_address[c["deposit"]] = [chains.Payment("f1" * 32, 30_000, 1, True)]
        self.btc.by_address[d["deposit"]] = [chains.Payment("f2" * 32, 32_000, 1, True)]
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual((self.state(c["order"]), self.state(d["order"])), ("submitted", "waiting"))

    def test_usdt_unique_amounts_late_wrong_expired(self):
        a = self.order(self.quote(2, 10 * pcdesk.MICRO, 20_000_000))
        b = self.order(self.quote(2, 10 * pcdesk.MICRO, 20_000_000))
        self.assertEqual((a["deposit"], b["deposit"]), ("TBANK", "TBANK"))
        self.assertEqual((a["amount"], b["amount"]), ("19999999", "19999998"))  # unique: 1 and 2 micro-USDT less
        # b is paid on time, a's amount arrives after the deadline.
        self.usdt.by_address["TBANK"] = [chains.Payment("b1" * 32, 19_999_998, 1, True)]
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "submitted")
        self.chain.h = 125
        self.usdt.by_address["TBANK"].append(chains.Payment("a1" * 32, 19_999_999, 0, False))
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "late")
        # A BTC order paid the wrong amount; another never paid and expires.
        self.chain.h = 100
        c = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        e = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        self.btc.by_address[c["deposit"]] = [chains.Payment("c1" * 32, 1_999, 1, True)]
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "wrong")
        self.chain.h = 201
        self.desk.watch_once()
        self.assertEqual(self.state(e["order"]), "expired")
        self.desk.resolve(("tina", "treasurer"), c["order"], "refunded 1999 sat to tb1qrefund by hand")
        self.assertEqual(self.state(c["order"]), "resolved")
        self.assertEqual(len(self.chain.paid), 1)  # only b was paid

    def test_restart_while_paying_never_pays_twice(self):
        a = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        self.btc.by_address[a["deposit"]] = [chains.Payment("ab" * 32, 2_000, 0, False)]
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "seen")
        self.btc.by_address[a["deposit"]] = [chains.Payment("ab" * 32, 2_000, 1, True)]
        self.desk.set_state(a["order"], "paying")  # as if the desk stopped while the wallet ran
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "check")
        self.desk.watch_once()
        self.assertEqual(self.chain.paid, [])
        # A wallet failure is recorded, not retried.
        self.chain.fail = True
        b = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        self.btc.by_address[b["deposit"]] = [chains.Payment("ac" * 32, 2_000, 1, True)]
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "failed")

    def test_orders_refused(self):
        buy = self.quote(1, pcdesk.MICRO, 2_000)
        self.desk.db.execute("update quotes set side='buy' where id=?", (buy,))
        r = lambda q, h=100: self.desk.handle({"op": "order", "quote_id": q, "customer": "pchy2_c", "other_address": "x", "height": str(h)})
        self.assertIn("fx-buy", r(buy)["reason"])
        self.assertIn("expired", r(self.quote(1, pcdesk.MICRO, 2_000, until=50))["reason"])
        self.assertIn("did not give", r("ff" * 32)["reason"])
        self.assertIn("position", r(self.quote(1, pcdesk.MICRO, 2 * 10**8))["reason"])  # over 1 BTC before any price


if __name__ == "__main__":
    unittest.main()
