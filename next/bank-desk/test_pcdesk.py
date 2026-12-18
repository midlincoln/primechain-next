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
import pcpay  # noqa: E402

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
        self.lock_list, self.fills, self.refunds = [], [], []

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


    def locks(self):
        return list(self.lock_list)

    def fill(self, trade, other_tx):
        h = "f" + f"{len(self.fills):063x}"
        self.fills.append((trade, other_tx))
        self.states[h] = "pending"
        return h

    def refund(self, trade):
        h = "e" + f"{len(self.refunds):063x}"
        self.refunds.append(trade)
        self.states[h] = "pending"
        return h


class FakeHot:
    """The hot wallet, without a network."""
    def __init__(self, btc=10**6, usdt=10**9):
        self.funds = {"BTC": btc, "USDT": usdt}
        self.sent, self.states, self.fail = [], {}, False
        self.btc_key = self.tron_key = None

    def addresses(self):
        return {"BTC": "tb1qhot", "USDT": "THOT"}

    def balance(self, name):
        return self.funds[name]

    def send(self, name, to, amount, exclude=()):
        if self.fail:
            raise RuntimeError("no connection")
        txid = f"{len(self.sent) + 1:064x}"
        self.sent.append((name, to, amount))
        self.funds[name] -= amount
        self.states[txid] = "pending"
        return txid, ([(f"{len(self.sent):064x}", 0)] if name == "BTC" else [])

    def tx_state(self, name, txid):
        return self.states.get(txid, "missing")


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
        self.currency_of = {}
        self.addr = {1: pcpay.btc_address(7), 2: pcpay.tron_address(7)}  # the customer's addresses on the other chains

    def tearDown(self):
        self.desk.db.close()
        self.dir.cleanup()

    def quote(self, currency, primes, other, until=200, side="sell"):
        self.n += 1
        qid = f"{self.n:064x}"
        self.desk.handle({"op": "quoted", "id": qid, "quote": "ab" * 10, "currency": str(currency), "side": side,
                          "primes": str(primes), "other": str(other), "until": str(until)})
        self.currency_of[qid] = currency
        return qid

    def order(self, qid, customer="pchy2_customer"):
        a = self.desk.handle({"op": "order", "quote_id": qid, "customer": customer, "other_address": self.addr[self.currency_of[qid]],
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
        self.assertEqual(self.desk.handle({"op": "order", "quote_id": f"{1:064x}", "customer": "pchy2_c", "other_address": self.addr[1],
                                           "height": "100"})["ok"], "0")
        # A refund address that is not one is refused when ordering.
        bad = self.desk.handle({"op": "order", "quote_id": self.quote(1, pcdesk.MICRO, 2_000), "customer": "pchy2_c",
                                "other_address": "THE_ADDRESS_IT_PRINTED", "height": "100"})
        self.assertIn("not a Bitcoin address", bad["reason"])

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
        self.assertIn("refund (no hot wallet)", self.desk.row(c["order"])["note"])
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_send(("tina", "treasurer"), c["order"])  # no hot wallet: refunded by hand, then resolved
        self.desk.resolve(("tina", "treasurer"), c["order"], "refunded 1999 sat by hand")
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
        r = lambda q, h=100: self.desk.handle({"op": "order", "quote_id": q, "customer": "pchy2_c", "other_address": self.addr[1],
                                               "height": str(h)})
        self.assertIn("sells no BTC", r(buy)["reason"])  # no hot wallet
        self.assertIn("expired", r(self.quote(1, pcdesk.MICRO, 2_000, until=50))["reason"])
        self.assertIn("did not give", r("ff" * 32)["reason"])
        self.assertIn("position", r(self.quote(1, pcdesk.MICRO, 2 * 10**8))["reason"])  # over 1 BTC before any price


class BuyTest(OrderTest):
    """Step 4: the customer buys; refunds from the hot wallet."""
    # The step 3 tests run once, in OrderTest, without a hot wallet.
    test_btc_sale_paid_automatically = test_limits_and_two_people = test_usdt_unique_amounts_late_wrong_expired = None
    test_restart_while_paying_never_pays_twice = test_orders_refused = None

    def setUp(self):
        super().setUp()
        self.hot = FakeHot()
        self.desk.hot = self.hot
        self.locks = 0

    def buy(self, currency, primes, other, customer="pchy2_customer"):
        qid = self.quote(currency, primes, other, until=self.chain.h + 8, side="buy")
        return qid, self.order(qid, customer)

    def lock(self, qid, customer="pchy2_customer", at=None):
        self.locks += 1
        lid = f"{0xC0DE00 + self.locks:064x}"
        self.chain.lock_list.append({"id": lid, "quote": qid, "customer": customer, "stage": "to fill",
                                     "deadline": (at or self.chain.h) + 240})
        return lid

    def test_buy_sent_filled_done(self):
        qid, a = self.buy(1, 10 * pcdesk.MICRO, 20_000)
        self.assertEqual((a["deposit"], a["amount"], a["until"]), ("", "20000", str(100 + 8 + 20)))
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "ordered")  # no lock yet: nothing sent
        lid = self.lock(qid)
        self.desk.watch_once()
        self.assertEqual(self.hot.sent, [("BTC", pcpay.btc_address(7), 20_000)])
        self.assertEqual(self.state(a["order"]), "sent")
        self.desk.watch_once()
        self.assertEqual((self.state(a["order"]), self.chain.fills), ("filling", [(lid, f"{1:064x}")]))
        self.chain.states[self.desk.row(a["order"])["fill_tx"]] = "included"
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "filled")
        st = self.desk.handle({"op": "status", "order": a["order"]})
        self.assertEqual((st["other_tx"], st["prime_tx"]), (f"{1:064x}", self.desk.row(a["order"])["fill_tx"]))
        self.hot.states[f"{1:064x}"] = "final"
        self.chain.lock_list[0]["stage"] = "filled"
        self.desk.watch_once()
        self.assertEqual((self.state(a["order"]), self.desk.row(a["order"])["send_final"]), ("filled", 1))
        self.chain.lock_list = []  # the dispute window ended: the primes are the bank's
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "done")
        self.assertEqual(len(self.hot.sent), 1)  # sent once
        # A USDT purchase sends the exact quoted amount.
        qid, b = self.buy(2, 10 * pcdesk.MICRO, 20_000_000)
        self.assertEqual(b["amount"], "20000000")
        self.lock(qid)
        self.desk.watch_once()
        self.assertEqual(self.hot.sent[-1], ("USDT", pcpay.tron_address(7), 20_000_000))

    def test_buy_limits_two_people_and_deadline(self):
        # 25 P: a treasurer sends.
        qid, a = self.buy(1, 25 * pcdesk.MICRO, 50_000)
        self.lock(qid)
        self.desk.watch_once()
        self.assertEqual((self.state(a["order"]), self.hot.sent), ("waiting", []))
        self.desk.manual_send(("tina", "treasurer"), a["order"])
        self.assertEqual(self.state(a["order"]), "sent")
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "filling")
        # 150 P: one approves, another sends.
        qid, b = self.buy(1, 150 * pcdesk.MICRO, 300_000)
        self.lock(qid)
        self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "approval")
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_send(("tom", "treasurer"), b["order"])  # not approved yet
        aid = self.desk.db.execute("select id from approvals where action='fx-send'").fetchone()[0]
        self.desk.decide(("tina", "treasurer"), aid, True)
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_send(("tina", "treasurer"), b["order"])  # the approver may not send
        self.desk.manual_send(("tom", "treasurer"), b["order"])
        self.assertEqual(self.hot.sent[-1][2], 300_000)
        # 30 P that nobody sends: refunded on our chain before the fill deadline.
        qid, c = self.buy(1, 30 * pcdesk.MICRO, 60_000)
        lid = self.lock(qid)
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "waiting")
        self.chain.h += 240 - 40
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "cancel")
        self.desk.watch_once()
        self.assertEqual((self.state(c["order"]), self.chain.refunds), ("refunding", [lid]))
        self.chain.states[self.desk.row(c["order"])["refund_tx"]] = "included"
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "refunded")
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_send(("tina", "treasurer"), c["order"])
        # A rejected approval refunds the primes too.
        qid, d = self.buy(1, 150 * pcdesk.MICRO, 300_000)
        self.lock(qid)
        self.desk.watch_once()
        aid = self.desk.db.execute("select id from approvals where action='fx-send' and status='waiting'").fetchone()[0]
        self.desk.decide(("tina", "treasurer"), aid, False)
        self.assertEqual(self.state(d["order"]), "cancel")

    def test_bank_cannot_pay_refunds(self):
        # The hot wallet is short at order time: refused. Short after the lock: the primes go back.
        self.hot.funds["BTC"] = 10_000
        r = self.desk.handle({"op": "order", "quote_id": self.quote(1, 10 * pcdesk.MICRO, 20_000, until=110, side="buy"),
                              "customer": "pchy2_customer", "other_address": self.addr[1], "height": "100"})
        self.assertIn("cannot send that much", r["reason"])
        self.hot.funds["BTC"] = 10**6
        qid, a = self.buy(1, 10 * pcdesk.MICRO, 20_000)
        self.hot.funds["BTC"] = 1_000
        lid = self.lock(qid)
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual((self.state(a["order"]), self.chain.refunds, self.hot.sent), ("refunding", [lid], []))
        # Locks the desk did not agree to: with no order, by another address, after the deadline, a second one.
        self.hot.funds["BTC"] = 10**6
        stray = self.lock(self.quote(1, pcdesk.MICRO, 2_000, side="buy"))
        qid, b = self.buy(1, pcdesk.MICRO, 2_000)
        other = self.lock(qid, customer="pchy2_someone_else")
        qid, c = self.buy(1, pcdesk.MICRO, 2_000)
        late = self.lock(qid, at=self.chain.h + 100)
        qid, d = self.buy(1, pcdesk.MICRO, 2_000)
        good = self.lock(qid)
        second = self.lock(qid)
        unknown = self.lock("77" * 32)  # not this desk's quote: left alone
        self.desk.watch_once()
        self.desk.watch_once()
        self.assertEqual(set(self.chain.refunds), {lid, stray, other, late, second})
        self.assertNotIn(unknown, self.chain.refunds)
        self.assertEqual(self.desk.row(d["order"])["lock_id"], good)
        self.assertEqual(len(self.hot.sent), 1)  # only the good lock got coins
        # An order with no lock expires.
        self.chain.h = self.desk.row(b["order"])["until"] + 1
        self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "expired")

    def test_restart_while_sending_and_dropped_sends(self):
        qid, a = self.buy(1, pcdesk.MICRO, 2_000)
        lid = self.lock(qid)
        self.desk.db.execute("update orders set state='sending', lock_id=?, lock_due=? where id=?", (lid, self.chain.h + 240, a["order"]))
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "check")
        self.desk.watch_once()
        self.assertEqual(self.hot.sent, [])  # never sent twice
        # A send the network forgets goes to a person after three passes.
        qid, b = self.buy(1, pcdesk.MICRO, 2_000)
        self.lock(qid)
        self.desk.watch_once()
        self.hot.states.clear()
        for _ in range(3):
            self.desk.watch_once()
        self.assertEqual(self.state(b["order"]), "check")
        self.assertEqual(len(self.hot.sent), 1)
        # A hot wallet error is recorded, not retried.
        self.hot.fail = True
        qid, c = self.buy(1, pcdesk.MICRO, 2_000)
        self.lock(qid)
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "failed")

    def test_sale_refunds_from_the_hot_wallet(self):
        # A wrong BTC amount goes back minus the fee allowance; a late USDT payment goes back whole.
        c = self.order(self.quote(1, pcdesk.MICRO, 2_000))
        self.btc.by_address[c["deposit"]] = [chains.Payment("c1" * 32, 1_999, 1, True)]
        self.desk.watch_once()
        self.assertEqual(self.state(c["order"]), "refunded")
        self.assertEqual(self.hot.sent, [("BTC", pcpay.btc_address(7), 1_799)])
        a = self.order(self.quote(2, 10 * pcdesk.MICRO, 20_000_000))
        self.chain.h = 125
        self.usdt.by_address["TBANK"] = [chains.Payment("a1" * 32, 19_999_999, 1, True)]
        self.desk.watch_once()
        self.assertEqual(self.state(a["order"]), "refunded")
        self.assertEqual(self.hot.sent[-1], ("USDT", pcpay.tron_address(7), 19_999_999))
        self.assertEqual(self.chain.paid, [])  # no primes for either
        # Over the automatic limit the refund waits for a treasurer, the state still says why.
        self.chain.h = 100
        e = self.order(self.quote(1, 25 * pcdesk.MICRO, 50_000))
        self.btc.by_address[e["deposit"]] = [chains.Payment("e1" * 32, 40_000, 1, True)]
        self.desk.watch_once()
        self.assertEqual(self.state(e["order"]), "wrong")
        with self.assertRaises(pcdesk.DeskError):
            self.desk.manual_paid(("tina", "treasurer"), e["order"], "ff" * 32)  # a refund is not a payment of primes
        self.desk.manual_send(("tina", "treasurer"), e["order"])
        self.assertEqual((self.state(e["order"]), self.hot.sent[-1][2]), ("refunded", 39_800))


if __name__ == "__main__":
    unittest.main()
