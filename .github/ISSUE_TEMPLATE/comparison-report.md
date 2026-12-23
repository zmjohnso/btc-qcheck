---
name: Comparison report
about: Report a difference between btc-qcheck and another tool on the same public addresses
title: "Comparison: <short description>"
labels: comparison
---

<!--
Public chain data only. Do not paste your own addresses, wallet exports or CSV files.
Please do not attach files. Paste text into this issue instead.
-->

## Versions

- btc-qcheck commit (`git rev-parse --short HEAD`):
- Other tool and version:
- Electrum server and version (for example Fulcrum 1.x, Electrs 0.11.1):
- Chain tip height when btc-qcheck was run:
- Block height the other tool judged at (if pinned):

## Differences

One row per script or address that differs.

| Address or script | btc-qcheck output (`ok`, `EXPOSED (address type)`, `EXPOSED (spent from)` or `EXPOSED (key spent elsewhere)`) | Other tool's level | Spent after the other tool's block? (yes / no / unknown) |
|---|---|---|---|
|  |  |  |  |

## Why you think it differs

<!--
btc-qcheck judges at the chain tip and only accepts P2PKH, P2SH, P2WPKH, P2WSH and P2TR addresses.
Say whether the difference looks like a bug, a different definition of "exposed", or a difference
in block height.
-->

## Command used

```
python3 btc_qcheck.py <file> --host <host> --port <port>
```
