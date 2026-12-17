# Testnet genesis files

## pcnext-testnet-5

- File: `pcnext-testnet-5-genesis.txt` (the three validators' public records; no keys or secrets)
- SHA-256 of the file: `2a2141afb5eb70ba65a9b6c3f7cffdbdf9fa2dfa8518904d5f200c5a5daf8d9a`
- Genesis digest the nodes report: `88fb2bb23af19024c8c8f147460c3aab2c7723a1a29016bdfb660d85c6b533cd`
- Needs a build from commit 6884450 or later (the Fed loan rules of 2026-12-17 change the blocks)

Public ports on every validator (192.81.209.230, 137.184.129.231, 134.209.215.17): **9339** (mining,
wallet, transactions) and **9341** (block downloads).

A follower (an independent, verified copy of the chain, with the index for history and queries):

```
network = pcnext-testnet-5
data_dir = /path/to/follower
genesis = /path/to/pcnext-testnet-5-genesis.txt
public_listen = 127.0.0.1:9439
upstream = 192.81.209.230:9339
block_peer = 192.81.209.230:9341
block_peer = 137.184.129.231:9341
block_peer = 134.209.215.17:9341
index = true
```

`primechain-next-validator follow --config follower.conf`

Mining: `primechain-next-miner mine --network pcnext-testnet-5 --key FILE --connect 192.81.209.230:9339`
(more `--connect` for the other validators).

Testnets are disposable: a reset brings a new genesis file here.
