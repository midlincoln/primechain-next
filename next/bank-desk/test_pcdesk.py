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


if __name__ == "__main__":
    unittest.main()
