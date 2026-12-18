"""The bank's hot wallet on the other chains (reference bank step 4): one signet key and one Nile key on
the desk's host, about a day's volume; the deposit keys stay offline. TEST NETWORKS ONLY.

The keys file (mode 0600, readable by the desk's user only) is JSON: {"btc": "<64 hex>", "tron": "<64 hex>"}.
Sending goes through pcpay's signing code; the desk records every send before it broadcasts.
"""
import json
import os
import stat

import pcpay


class HotWallet:
    def __init__(self, keys_file, btc_api=pcpay.SIGNET, tron_api=pcpay.NILE, contract=pcpay.NILE_USDT):
        st = os.stat(keys_file)
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError(f"{keys_file} must be readable by its owner only (chmod 600)")
        with open(keys_file) as f:
            k = json.load(f)
        self.btc_key = int(k["btc"], 16) if k.get("btc") else None
        self.tron_key = int(k["tron"], 16) if k.get("tron") else None
        self.btc_api, self.tron_api, self.contract = btc_api, tron_api, contract

    def addresses(self):
        return {"BTC": pcpay.btc_address(self.btc_key) if self.btc_key else None,
                "USDT": pcpay.tron_address(self.tron_key) if self.tron_key else None}

    def balance(self, name):
        """What can be sent now, in the smallest unit (BTC: confirmed and our own unconfirmed change alike)."""
        if name == "BTC":
            if not self.btc_key:
                return 0
            conf, unconf = pcpay.btc_balance(self.btc_key, self.btc_api)
            return conf + unconf
        if not self.tron_key:
            return 0
        trx, usdt, active = pcpay.tron_balance(self.tron_key, self.tron_api, self.contract)
        return usdt if active and trx >= 30_000_000 else 0  # a USDT transfer burns up to about 30 TRX for energy

    def check_address(self, name, address):
        """Raises ValueError unless `address` is one this wallet can send to."""
        if name == "BTC":
            pcpay.script_for(address)
        else:
            pcpay.tron_hex(address)

    def send(self, name, to, amount, exclude=()):
        """Returns (txid, inputs spent). BTC sends do not signal replacement."""
        if name == "BTC":
            txid, _, spent = pcpay.btc_send(self.btc_key, to, amount, self.btc_api, exclude=exclude, rbf=False)
            return txid, spent
        return pcpay.tron_send_usdt(self.tron_key, to, amount, self.tron_api, self.contract), []

    def tx_state(self, name, txid):
        """final, pending, missing (BTC) or failed (Tron)."""
        if name == "BTC":
            return pcpay.btc_tx_state(txid, self.btc_api)
        return pcpay.tron_tx_state(txid, self.tron_api)
