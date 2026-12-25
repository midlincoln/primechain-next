# Testnet genesis files

## pcnext-testnet-6

- File: `pcnext-testnet-6-genesis.txt` (the three validators' public records; no keys or secrets)
- SHA-256 of the file: `34caf550b47c38c34981a3755fced722d4b6235347e936a820404d74c01a5349`
- Genesis digest the nodes report: `5bf0ffd58ef03ccc656f348838c293b4d1c49ea14207b64dd64974407ef77932`
- Needs a build from commit 0ab6fb4 or later (cash changes the blocks). A follower needs no Rust:
  configure with `-DPRIMECHAIN_WITHOUT_PLONKY3=ON` for a miner, a follower or a wallet without cash

Public ports on every validator (192.81.209.230, 137.184.129.231, 134.209.215.17): **9339** (mining,
wallet, transactions) and **9341** (block downloads).

A follower (an independent, verified copy of the chain, with the index for history and queries):

```
network = pcnext-testnet-6
data_dir = /path/to/follower
genesis = /path/to/pcnext-testnet-6-genesis.txt
public_listen = 127.0.0.1:9439
upstream = 192.81.209.230:9339
block_peer = 192.81.209.230:9341
block_peer = 137.184.129.231:9341
block_peer = 134.209.215.17:9341
index = true
```

`primechain-next-validator follow --config follower.conf`

Mining: `primechain-next-miner mine --network pcnext-testnet-6 --key FILE --connect 192.81.209.230:9339`
(more `--connect` for the other validators).

Testnets are disposable: a reset brings a new genesis file here.
