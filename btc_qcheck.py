#!/usr/bin/env python3
"""Flag quantum-exposed Bitcoin addresses from a CSV of your addresses, using your own Electrum server.

An address holding funds is quantum-exposed if its public key is already on-chain:
  1. its type reveals the key on receipt (P2TR), or
  2. it has been spent from before (address reuse).

Only your Electrum server (Electrs/Fulcrum) is contacted; nothing goes to a third party.
Standard library only.

Usage:
  btc_qcheck.py UTXOS.csv [UTXOS2.csv ...] --host 192.168.1.10 --port 50001
  btc_qcheck.py UTXOS.csv --host 192.168.1.10 --port 50002 --ssl
  btc_qcheck.py UTXOS.csv --host abc...xyz.onion --port 50001 --proxy 127.0.0.1:9050
"""
import argparse
import csv
import hashlib
import json
import socket
import ssl
import sys

# ---------------------------------------------------------------- addresses

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def base58check_decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5 or sha256d(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("bad base58 checksum")
    return raw[0], raw[1:-4]


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def bech32_decode(addr):
    """Return (witness_version, program_bytes) for a mainnet bc1 address."""
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("mixed-case bech32")
    addr = addr.lower()
    pos = addr.rfind("1")
    hrp, data_part = addr[:pos], addr[pos + 1:]
    if hrp != "bc" or len(data_part) < 7:
        raise ValueError("not a mainnet bech32 address")
    data = [BECH32.index(c) for c in data_part]
    const = bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    version = data[0]
    if const != (1 if version == 0 else 0x2BC830A3):
        raise ValueError("bad bech32 checksum")
    acc, bits, out = 0, 0, []
    for v in data[1:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc << (8 - bits)) & 0xFF:
        raise ValueError("bad bech32 padding")
    return version, bytes(out)


def classify(addr):
    """Return (type_name, scriptPubKey bytes) for a mainnet address."""
    if addr.lower().startswith("bc1"):
        version, prog = bech32_decode(addr)
        if version == 0 and len(prog) == 20:
            return "P2WPKH", b"\x00\x14" + prog
        if version == 0 and len(prog) == 32:
            return "P2WSH", b"\x00\x20" + prog
        if version == 1 and len(prog) == 32:
            return "P2TR", b"\x51\x20" + prog
        raise ValueError(f"unsupported witness program in {addr}")
    prefix, h = base58check_decode(addr)
    if prefix == 0x00 and len(h) == 20:
        return "P2PKH", b"\x76\xa9\x14" + h + b"\x88\xac"
    if prefix == 0x05 and len(h) == 20:
        return "P2SH", b"\xa9\x14" + h + b"\x87"
    raise ValueError(f"unsupported address {addr}")


def scripthash(spk):
    return hashlib.sha256(spk).digest()[::-1].hex()


# ---------------------------------------------------------------- raw transactions


def parse_tx(raw):
    """Return ([(prev_txid_hex, vout)], [scriptPubKey bytes]) for a serialized tx."""
    pos = 4  # version

    def take(n):
        nonlocal pos
        chunk = raw[pos:pos + n]
        if len(chunk) != n:
            raise ValueError("truncated transaction")
        pos += n
        return chunk

    def varint():
        first = take(1)[0]
        if first < 0xFD:
            return first
        return int.from_bytes(take({0xFD: 2, 0xFE: 4, 0xFF: 8}[first]), "little")

    segwit = raw[pos:pos + 2] == b"\x00\x01"
    if segwit:
        pos += 2
    inputs = []
    for _ in range(varint()):
        prev = take(32)[::-1].hex()
        vout = int.from_bytes(take(4), "little")
        take(varint())  # scriptSig
        take(4)  # sequence
        inputs.append((prev, vout))
    outputs = []
    for _ in range(varint()):
        take(8)  # value
        outputs.append(take(varint()))
    return inputs, outputs  # witness and locktime are not needed


# ---------------------------------------------------------------- Electrum client


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("proxy closed the connection")
        data += chunk
    return data


def socks5_connect(proxy, host, port, timeout):
    """Connect to host:port through a SOCKS5 proxy (e.g. Tor). The proxy resolves the name,
    so .onion hosts work and no DNS lookup happens locally."""
    sock = socket.create_connection(proxy, timeout=timeout)
    sock.sendall(b"\x05\x01\x00")  # version 5, one method: no auth
    if recv_exact(sock, 2) != b"\x05\x00":
        raise ConnectionError("SOCKS5 proxy refused the no-auth handshake")
    name = host.encode()
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    _, status, _, atyp = recv_exact(sock, 4)
    if status != 0:
        raise ConnectionError(f"SOCKS5 connect to {host}:{port} failed (code {status}); is the onion service reachable?")
    recv_exact(sock, {1: 4, 4: 16}.get(atyp) or recv_exact(sock, 1)[0])  # bound address
    recv_exact(sock, 2)  # bound port
    return sock


class Electrum:
    def __init__(self, host, port, use_ssl, proxy=None, timeout=60):
        if proxy:
            sock = socks5_connect(proxy, host, port, timeout)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False  # your own server, usually self-signed
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        self.sock = sock
        self.f = sock.makefile("rwb")
        self.next_id = 0
        self.call("server.version", "btc_qcheck", "1.4")

    def close(self):
        self.f.close()
        self.sock.close()

    def call(self, method, *params):
        self.next_id += 1
        self.f.write(json.dumps({"id": self.next_id, "method": method, "params": list(params)}).encode() + b"\n")
        self.f.flush()
        reply = json.loads(self.f.readline())
        if "error" in reply and reply["error"]:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]


# ---------------------------------------------------------------- analysis


def spent_from(client, spk, tx_cache):
    """True if any output paying `spk` has been spent (confirmed or in mempool)."""
    txids = [h["tx_hash"] for h in client.call("blockchain.scripthash.get_history", scripthash(spk))]
    parsed = {}
    for txid in txids:
        if txid not in tx_cache:
            tx_cache[txid] = parse_tx(bytes.fromhex(client.call("blockchain.transaction.get", txid)))
        parsed[txid] = tx_cache[txid]
    funded = {(txid, n) for txid, (_, outs) in parsed.items() for n, s in enumerate(outs) if s == spk}
    return any(prev in funded for ins, _ in parsed.values() for prev in ins)


def check_address(client, addr, tx_cache):
    kind, spk = classify(addr)
    bal = client.call("blockchain.scripthash.get_balance", scripthash(spk))
    sats = bal["confirmed"] + bal["unconfirmed"]
    if kind == "P2TR":
        status = "EXPOSED (address type)"
    elif spent_from(client, spk, tx_cache):
        status = "EXPOSED (spent from)"
    else:
        status = "ok"
    return kind, sats, status


def read_addresses(paths):
    seen = {}
    for path in paths:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if "Address" not in (reader.fieldnames or []):
                sys.exit(f"{path}: no 'Address' column. Sparrow: UTXOs tab > Export. Other wallets: see README.")
            for row in reader:
                if row["Address"]:
                    seen[row["Address"]] = None
    return list(seen)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("utxo_csv", nargs="+", help="CSV(s) with an 'Address' column (e.g. Sparrow UTXOs export)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=50001)
    ap.add_argument("--ssl", action="store_true", help="use TLS (certificate not verified)")
    ap.add_argument("--proxy", metavar="HOST:PORT",
                    help="SOCKS5 proxy, e.g. 127.0.0.1:9050 (tor daemon) or 127.0.0.1:9150 (Tor Browser)")
    args = ap.parse_args()
    proxy = None
    if args.proxy:
        phost, _, pport = args.proxy.rpartition(":")
        if not phost or not pport.isdigit():
            ap.error("--proxy must look like HOST:PORT")
        proxy = (phost, int(pport))

    addresses = read_addresses(args.utxo_csv)
    client = Electrum(args.host, args.port, args.ssl, proxy)
    tx_cache, rows = {}, []
    for i, addr in enumerate(addresses, 1):
        print(f"checking {i}/{len(addresses)}", end="\r", file=sys.stderr, flush=True)
        try:
            classify(addr)
        except ValueError:
            rows.append((addr, "?", None, "NOT CHECKED (unsupported address)"))
            continue
        rows.append((addr, *check_address(client, addr, tx_cache)))
    print(" " * 30, end="\r", file=sys.stderr)

    print(f"{'ADDRESS':<64} {'TYPE':<7} {'BTC':>14}  STATUS")
    for addr, kind, sats, status in rows:
        btc = "-" if sats is None else f"{sats / 1e8:.8f}"
        print(f"{addr:<64} {kind:<7} {btc:>14}  {status}")
    checked = [r for r in rows if r[2] is not None]
    exposed = [r for r in rows if r[3].startswith("EXPOSED")]
    total = sum(r[2] for r in checked)
    at_risk = sum(r[2] for r in exposed)
    print(f"\n{len(exposed)} of {len(checked)} addresses exposed, {at_risk / 1e8:.8f} of {total / 1e8:.8f} BTC")
    print("Note: keys exposed off-chain (signed messages, BCH spends) are not detected.")
    if len(checked) < len(rows):
        sys.exit(f"WARNING: {len(rows) - len(checked)} address(es) NOT CHECKED; see the table above.")


if __name__ == "__main__":
    main()
