"""Watching the other chains through public APIs (testnet: Bitcoin signet via mempool.space, USDT on
Tron Nile via TronGrid). Each watcher answers one question: which payments has an address received?
`fetch(url) -> parsed JSON` is passed in, so tests use recorded answers.
"""
import json
import urllib.request


def http_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "primechain-reference-bank/1", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


class Payment:
    """One incoming payment: its transaction, the amount in the coin's smallest unit, and its state."""

    def __init__(self, txid, amount, confirmations, final):
        self.txid, self.amount, self.confirmations, self.final = txid, amount, confirmations, final

    def __repr__(self):
        return f"Payment({self.txid[:12]}, {self.amount}, conf={self.confirmations}, final={self.final})"


class BitcoinWatcher:
    """mempool.space's API (Esplora). Final: at least `confirmations` blocks deep."""

    def __init__(self, api, confirmations=1, fetch=http_json):
        self.api, self.confirmations, self.fetch = api.rstrip("/"), confirmations, fetch

    def payments(self, address):
        tip = int(self.fetch(f"{self.api}/blocks/tip/height"))
        out = []
        for tx in self.fetch(f"{self.api}/address/{address}/txs"):
            amount = sum(v.get("value", 0) for v in tx.get("vout", []) if v.get("scriptpubkey_address") == address)
            if amount <= 0:
                continue
            st = tx.get("status", {})
            conf = tip - st["block_height"] + 1 if st.get("confirmed") else 0
            out.append(Payment(tx["txid"], amount, conf, conf >= self.confirmations))
        return out


class TronUsdtWatcher:
    """TronGrid's TRC20 history of the bank's one address. Final: solidified (TronGrid's confirmed list)."""

    def __init__(self, api, contract, fetch=http_json):
        self.api, self.contract, self.fetch = api.rstrip("/"), contract, fetch

    def _transfers(self, address, confirmed):
        url = (f"{self.api}/v1/accounts/{address}/transactions/trc20?limit=200&only_to=true"
               f"&contract_address={self.contract}" + ("&only_confirmed=true" if confirmed else ""))
        got = self.fetch(url)
        return [t for t in got.get("data", []) if t.get("type") == "Transfer" and t.get("to") == address
                and t.get("token_info", {}).get("address") == self.contract]

    def payments(self, address):
        final = {t["transaction_id"] for t in self._transfers(address, True)}
        return [Payment(t["transaction_id"], int(t["value"]), 1 if t["transaction_id"] in final else 0,
                        t["transaction_id"] in final) for t in self._transfers(address, False)]
