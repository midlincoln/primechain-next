#!/usr/bin/env python3
"""Publishes the testnet puzzles as puzzles.json on primechainlabs.com (read only).

Run every minute (systemd timer) on a host with a synced follower. It asks the follower with
`primechain-next-wallet puzzles --json`, adds the time, and uploads the file only when a puzzle
changed, or every HEARTBEAT seconds so the page can show how fresh the data is. No keys are
involved except the upload key; nothing is signed or sent to the chain.
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

WALLET = os.environ.get("PC_WALLET", "/opt/pcnext/publish/primechain-next-wallet")
NETWORK = os.environ.get("PC_NETWORK", "pcnext-testnet-5")
QUERY = os.environ.get("PC_QUERY", "/var/lib/pcnext/follower/query.sock")
RUN_AS = os.environ.get("PC_RUN_AS", "pcnext")
STATE = os.environ.get("PC_STATE", "/var/lib/pcnext-publish/puzzles.state")
KEY = os.environ.get("PC_UPLOAD_KEY", "/root/.ssh/primechain_midlincoln_records_rsa")
DEST = os.environ.get("PC_UPLOAD_DEST", "midlincoln@162.144.144.127:public_html/primechainlabs.com/puzzles.json")
HEARTBEAT = int(os.environ.get("PC_HEARTBEAT", "600"))


def main() -> int:
    out = subprocess.run(["sudo", "-u", RUN_AS, WALLET, "puzzles", "--network", NETWORK, "--query", QUERY, "--json"],
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        print("wallet:", out.stderr.strip(), file=sys.stderr)
        return 1
    data = json.loads(out.stdout)
    digest = hashlib.sha256(json.dumps(data["puzzles"], sort_keys=True).encode()).hexdigest()
    last_digest, last_time = "", 0.0
    try:
        last_digest, t = open(STATE).read().split()
        last_time = float(t)
    except (OSError, ValueError):
        pass
    now = time.time()
    if digest == last_digest and now - last_time < HEARTBEAT:
        return 0
    data["updated"] = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(data, f, separators=(",", ":"))
        path = f.name
    os.chmod(path, 0o644)
    try:
        up = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", "-o", "HostKeyAlgorithms=+ssh-rsa",
                             "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa", "-i", KEY, path, DEST],
                            capture_output=True, text=True, timeout=120)
    finally:
        os.unlink(path)
    if up.returncode != 0:
        print("upload:", up.stderr.strip(), file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as f:
        f.write(f"{digest} {now}\n")
    print(f"uploaded: height {data['height']}, {len(data['puzzles'])} puzzle(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
