# btc-qcheck

Check, privately, which of your Bitcoin addresses have an exposed public key and are therefore
at risk if a quantum computer capable of breaking elliptic-curve cryptography is ever built.

Your addresses are only ever sent to **your own Electrum server** (Electrs or Fulcrum). No
third-party explorer, no API key, no account. Python 3 standard library only.

## What counts as exposed

An address that holds funds is flagged when its public key is already visible on-chain:

| Reason | Detail |
|---|---|
| Address type | Taproot (`bc1p...`) reveals the key as soon as it receives funds |
| Address reuse | Any address that has ever been spent from (confirmed or in the mempool) has revealed its key |
| Key reuse | A `1...` or `bc1q...` address whose key was spent from under its `1...`, `bc1q...` or `3...` (wrapped SegWit) form |

Other addresses that have never spent and are not Taproot (P2PKH `1...`, P2SH `3...`,
P2WPKH/P2WSH `bc1q...`) report `ok`. The spend check also catches an address that spent and sent the change back to itself.

This is the same definition used by the [Bitcoin Risq List](https://bitcoin-risq-list.projecteleven.com/),
but computed locally from your own addresses instead of looked up in a published list.

**Not detected:** keys exposed off-chain, such as signed messages or spends on a Bitcoin fork
(for example Bitcoin Cash).

Also not detected: a key published by a transaction outside the address's own history, such as a
P2PK or bare multisig output paying the same key. For example, `16LoW7y83wtawMg5XmT4M3Q7EdjjUmenjM`
reports `ok` although the coinbase of block 7 shows its key.

Key reuse across address types is only partly covered: a `3...` address is not checked against the
other forms of its key, and keys reused in multisig or Taproot scripts are not detected.

`ok` means "not exposed on the Bitcoin chain", not "safe".

## Quick start

Requires Python 3.8 or newer (tested on 3.14) and an Electrum server you control.

```
git clone https://github.com/zmjohnso/btc-qcheck.git
cd btc-qcheck
python3 btc_qcheck.py my-utxos.csv --host 192.168.1.10 --port 50001
```

Example output:

```
ADDRESS                                                          TYPE             BTC  STATUS
bc1q...                                                          P2WPKH    0.01000000  ok
bc1p...                                                          P2TR      0.02000000  EXPOSED (address type)
1...                                                             P2PKH     0.00500000  EXPOSED (spent from)

2 of 3 addresses exposed, 0.02500000 of 0.03500000 BTC
```

## Connecting to your server

| Setup | Command |
|---|---|
| Plain TCP on your LAN | `--host 192.168.1.10 --port 50001` |
| TLS | `--host 192.168.1.10 --port 50002 --ssl` |
| Tor onion service | `--host YOURADDRESS.onion --port 50001 --proxy 127.0.0.1:9050` |

- `--ssl` does **not** verify the certificate, because home servers are usually self-signed.
  Only use it with a server you control. It hides traffic from passive listeners, but does not
  stop someone on the path from impersonating your server.
- Plain TCP is unencrypted: anyone on the path can read which addresses you check. Use it only on
  your own network.
- For `--proxy`, run a local Tor SOCKS proxy: the Tor daemon listens on `127.0.0.1:9050`
  (`brew install tor && brew services start tor`) and Tor Browser on `127.0.0.1:9150`.
  Name resolution happens inside Tor, so `.onion` hosts work and no local DNS lookup occurs.
- Over Tor each address costs several round trips, so large wallets take a few minutes.
  Progress is printed to stderr.

## Verify your setup

A result of "0 exposed" is also what a misconfigured setup would show, so test it once against two
public addresses that are known to be exposed. Save this as `controls.csv`:

```
Address
bc1qf9hja4cy9y79mdj03xvfgcs2598wkp5dg9stje
bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

Then run it with the same connection options you use for your own addresses:

```
python3 btc_qcheck.py controls.csv --host 192.168.1.10 --port 50001
```

Both addresses must come back as exposed (balances may differ):

```
bc1qf9hja4cy9y79mdj03xvfgcs2598wkp5dg9stje   P2WPKH  ...  EXPOSED (spent from)
bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0   P2TR  ...  EXPOSED (address type)
```

- The first address has spent on-chain, so it stays exposed permanently. It exercises your
  server's history and raw-transaction replies.
- The second is a Taproot address from the BIP 350 test vectors. It exercises the address-type rule.

If either shows `ok`, or the run errors out, do not trust the results for your own addresses.
Check that your server is fully synced. This check has been verified against Electrs 0.11.1 only;
other servers such as Fulcrum have not been tested.

## Getting your addresses

The tool reads any CSV whose header row contains a column named exactly `Address`. Other columns
are ignored. Duplicate addresses are merged, and you can pass several files at once.
Balances come from your server, not from the CSV.

### Sparrow

1. Open the wallet and select the **UTXOs** tab.
2. Click the small circle-with-down-arrow icon next to the `UTXOs: N` count at the top.
   Its tooltip reads "Export UTXOs as CSV".
3. Repeat for each wallet and pass all the files to the script.

### Any other wallet

Create a text file whose first line is `Address` followed by one address per line:

```
Address
bc1q...
3...
```

Then list the addresses that hold funds from your wallet:

- **Bitcoin Core:** `{ echo Address; bitcoin-cli listunspent | jq -r '.[].address' | sort -u; } > addrs.csv`
- **Electrum, Blockstream Green, Trezor Suite, Ledger Live, BlueWallet, etc.:** use the wallet's
  address list or coin/UTXO view and copy or export the funded addresses into the file above.
  Menu names vary by wallet and version.

Only addresses that currently hold funds matter. Empty addresses can be left out.

## Keep your exports private

A wallet export is a list of your real addresses. `.gitignore` excludes `*.csv` so an
export can't be committed by accident, but keep your files outside the repo folder when you can.

## Updating

There are no dependencies to install, so updating is just:

```
cd btc-qcheck
git pull
python3 -m unittest -v test_btc_qcheck
```

### Supporting a new wallet export

If a wallet's CSV uses a different column name, the quickest fix is to rename that header to
`Address`. To support it permanently, edit `read_addresses` in `btc_qcheck.py`; it is the only
function that knows about the input format.

### Supporting new address types

Address parsing lives in `classify`, which returns `(type name, scriptPubKey)`. To add a type,
return its scriptPubKey there, and set which types are exposed by type alone in `check_address`
(currently only `P2TR`). If Bitcoin adopts post-quantum address types, those are the two places
to change.

## Tests

```
python3 -m unittest -v test_btc_qcheck
```

The tests cover address decoding against the BIP 173/350 vectors, transaction parsing, and
full runs against a fake Electrum server and a fake SOCKS5 proxy. They use only public test
vectors and never touch the network.

## Limitations

- Mainnet addresses only: P2PKH, P2SH, P2WPKH, P2WSH, P2TR. Anything else is listed as
  `NOT CHECKED`, left out of the totals, and makes the run exit with an error.
- Addresses are queried one at a time.
- An address the server returns an error for is listed as `NOT CHECKED`. If the connection drops or
  times out, that address and all later ones are listed as `NOT CHECKED`; run the tool again.
- Not security advice. If you find exposed funds, the general guidance is to move them to a fresh
  address that hides its key (P2PKH, P2SH, P2WPKH or P2WSH) and not reuse addresses afterward.

## License

MIT
