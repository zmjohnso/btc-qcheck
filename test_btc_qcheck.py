import contextlib
import csv
import hashlib
import io
import json
import socket
import socketserver
import tempfile
import threading
import unittest
from unittest import mock

import btc_qcheck as m

ADDR = {
    "P2WPKH": ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
    "P2WSH": ("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
              "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
    "P2TR": ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
             "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    "P2PKH": ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac"),
    "P2SH": ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"),
}


def make_tx(inputs, outputs, segwit=False):
    """inputs: [(prev_txid_hex, vout)], outputs: [scriptPubKey bytes]."""
    b = b"\x02\x00\x00\x00" + (b"\x00\x01" if segwit else b"") + bytes([len(inputs)])
    for txid, vout in inputs:
        b += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little") + b"\x00" + b"\xff\xff\xff\xff"
    b += bytes([len(outputs)])
    for spk in outputs:
        b += (1000).to_bytes(8, "little") + bytes([len(spk)]) + spk
    if segwit:
        b += b"".join(b"\x01\x02\xaa\xbb" for _ in inputs)
    return b + b"\x00\x00\x00\x00"


def txid_of(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


class AddressTests(unittest.TestCase):
    def test_known_vectors(self):
        for kind, (addr, spk) in ADDR.items():
            self.assertEqual(m.classify(addr), (kind, bytes.fromhex(spk)), kind)

    def test_bad_checksum_rejected(self):
        with self.assertRaises(ValueError):
            m.classify("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")
        with self.assertRaises(ValueError):
            m.classify("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3")


class SiblingTests(unittest.TestCase):
    def test_ripemd160_vectors(self):
        self.assertEqual(m.ripemd160(b"").hex(), "9c1185a5c5e9fc54612808977ee8f548b2258d31")
        self.assertEqual(m.ripemd160(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        self.assertEqual(m.ripemd160(b"a" * 80).hex(), hashlib.new("ripemd160", b"a" * 80).hexdigest())

    def test_p2sh_p2wpkh_sibling_of_bip173_key(self):
        h = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        self.assertIn(m.classify("3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN")[1], m.sibling_scripts(h))


class TxParseTests(unittest.TestCase):
    def test_legacy_and_segwit_parse_the_same(self):
        prev = "ab" * 32
        outs = [bytes.fromhex(ADDR["P2WPKH"][1]), bytes.fromhex(ADDR["P2TR"][1])]
        for segwit in (False, True):
            ins, parsed_outs = m.parse_tx(make_tx([(prev, 3)], outs, segwit))
            self.assertEqual(ins, [(prev, 3)])
            self.assertEqual(parsed_outs, outs)


class FakeElectrum(socketserver.StreamRequestHandler):
    chain = {}  # scripthash -> [txid]; set per test
    txs = {}  # txid -> raw bytes
    balances = {}  # scripthash -> sats
    errors = set()  # scripthashes whose history the server refuses
    drops = set()  # scripthashes whose history request closes the connection

    def handle(self):
        for line in self.rfile:
            req = json.loads(line)
            method, params = req["method"], req["params"]
            if method == "blockchain.scripthash.get_history" and params[0] in self.drops:
                return
            if method == "blockchain.scripthash.get_history" and params[0] in self.errors:
                self.wfile.write(json.dumps({"id": req["id"], "error": "history too large"}).encode() + b"\n")
                continue
            if method == "server.version":
                result = ["fake", "1.4"]
            elif method == "blockchain.scripthash.get_history":
                result = [{"tx_hash": t, "height": 1} for t in self.chain.get(params[0], [])]
            elif method == "blockchain.scripthash.get_balance":
                result = {"confirmed": self.balances.get(params[0], 0), "unconfirmed": 0}
            elif method == "blockchain.transaction.get":
                result = self.txs[params[0]].hex()
            else:
                self.wfile.write(json.dumps({"id": req["id"], "error": "unknown"}).encode() + b"\n")
                continue
            self.wfile.write(json.dumps({"id": req["id"], "result": result}).encode() + b"\n")


class FakeSocks5(socketserver.BaseRequestHandler):
    """Minimal SOCKS5 proxy that records the requested name and forwards to `target_port`."""
    requested = []
    target_port = 0

    def handle(self):
        s = self.request
        assert s.recv(3) == b"\x05\x01\x00"
        s.sendall(b"\x05\x00")
        head = s.recv(5)  # ver, cmd, rsv, atyp, name length
        assert head[:2] == b"\x05\x01" and head[3] == 3
        name = m.recv_exact(s, head[4]).decode()
        port = int.from_bytes(m.recv_exact(s, 2), "big")
        FakeSocks5.requested.append((name, port))
        upstream = socket.create_connection(("127.0.0.1", FakeSocks5.target_port))
        s.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)

        def pump(src, dst):
            try:
                while (data := src.recv(4096)):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for x in (src, dst):
                    try:
                        x.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=pump, args=(upstream, s), daemon=True).start()
        pump(s, upstream)


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        spk = {k: bytes.fromhex(v[1]) for k, v in ADDR.items()}
        self.spk = spk
        FakeElectrum.errors, FakeElectrum.drops = set(), set()
        # P2WPKH: funded, never spent.  P2PKH: funded then spent from.  P2TR: funded only.
        # P2SH: funded, then spent with change back to itself (self-send).
        fund_wpkh = make_tx([("11" * 32, 0)], [spk["P2WPKH"]])
        fund_pkh = make_tx([("22" * 32, 0)], [spk["P2PKH"]])
        spend_pkh = make_tx([(txid_of(fund_pkh), 0)], [spk["P2WPKH"]])
        fund_tr = make_tx([("33" * 32, 0)], [spk["P2TR"]])
        fund_sh = make_tx([("44" * 32, 0)], [spk["P2SH"]])
        selfsend_sh = make_tx([(txid_of(fund_sh), 0)], [spk["P2SH"]], segwit=True)
        raws = [fund_wpkh, fund_pkh, spend_pkh, fund_tr, fund_sh, selfsend_sh]
        FakeElectrum.txs = {txid_of(r): r for r in raws}
        sh = {k: m.scripthash(v) for k, v in spk.items()}
        FakeElectrum.chain = {
            sh["P2WPKH"]: [txid_of(fund_wpkh), txid_of(spend_pkh)],
            sh["P2PKH"]: [txid_of(fund_pkh), txid_of(spend_pkh)],
            sh["P2TR"]: [txid_of(fund_tr)],
            sh["P2SH"]: [txid_of(fund_sh), txid_of(selfsend_sh)],
        }
        FakeElectrum.balances = {sh["P2WPKH"]: 5000, sh["P2PKH"]: 0, sh["P2TR"]: 7000, sh["P2SH"]: 1000}
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeElectrum)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = m.Electrum("127.0.0.1", self.server.server_address[1], False)

    def tearDown(self):
        self.client.close()  # lets the handler thread exit so server_close() can join it
        self.server.shutdown()
        self.server.server_close()

    def test_statuses(self):
        cache = {}
        got = {k: m.check_address(self.client, ADDR[k][0], cache) for k in ("P2WPKH", "P2PKH", "P2TR", "P2SH")}
        self.assertEqual(got["P2WPKH"], ("P2WPKH", 5000, "ok"))
        self.assertEqual(got["P2PKH"], ("P2PKH", 0, "EXPOSED (spent from)"))
        self.assertEqual(got["P2TR"], ("P2TR", 7000, "EXPOSED (address type)"))
        self.assertEqual(got["P2SH"], ("P2SH", 1000, "EXPOSED (spent from)"))

    def test_key_spent_from_under_another_address_type(self):
        h = bytes.fromhex(ADDR["P2WPKH"][1])[2:]
        for i, spent in enumerate(m.sibling_scripts(h)):
            fund = make_tx([(f"{0x55 + i:02x}" * 32, 0)], [spent])
            spend = make_tx([(txid_of(fund), 0)], [self.spk["P2TR"]])
            FakeElectrum.txs.update({txid_of(r): r for r in (fund, spend)})
            FakeElectrum.chain = {m.scripthash(spent): [txid_of(fund), txid_of(spend)]}
            expected = "EXPOSED (spent from)" if spent == self.spk["P2WPKH"] else "EXPOSED (key spent elsewhere)"
            self.assertEqual(m.check_address(self.client, ADDR["P2WPKH"][0], {}), ("P2WPKH", 5000, expected))

    def test_connects_through_socks5_proxy_by_hostname(self):
        FakeSocks5.requested = []
        FakeSocks5.target_port = self.server.server_address[1]
        proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeSocks5)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        client = m.Electrum("exampleonionaddress.onion", 50001, False, proxy=("127.0.0.1", proxy.server_address[1]))
        try:
            self.assertEqual(FakeSocks5.requested, [("exampleonionaddress.onion", 50001)])
            self.assertEqual(m.check_address(client, ADDR["P2WPKH"][0], {}), ("P2WPKH", 5000, "ok"))
        finally:
            client.close()
            proxy.shutdown()
            proxy.server_close()

    def test_unsupported_address_is_reported_and_the_rest_still_checked(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write(f"Address\n{ADDR['P2WPKH'][0]}\nnot-an-address\n{ADDR['P2TR'][0]}\n")
        argv = ["btc_qcheck.py", f.name, "--port", str(self.server.server_address[1])]
        out = io.StringIO()
        with mock.patch("sys.argv", argv), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_:
            m.main()
        self.assertIn("NOT CHECKED", str(exit_.exception.code))
        self.assertIn("NOT CHECKED (unsupported address)", out.getvalue())
        self.assertIn("1 of 2 addresses exposed, 0.00007000 of 0.00012000 BTC", out.getvalue())

    def run_main(self, kinds, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write("Address\n" + "".join(f"{ADDR[k][0]}\n" for k in kinds))
        argv = ["btc_qcheck.py", f.name, "--port", str(self.server.server_address[1]), *extra]
        out = io.StringIO()
        with mock.patch("sys.argv", argv), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_:
            m.main()
        return out.getvalue(), str(exit_.exception.code)

    def test_server_error_skips_only_that_address(self):
        FakeElectrum.errors = {m.scripthash(self.spk["P2PKH"])}
        out, code = self.run_main(["P2WPKH", "P2PKH", "P2TR"])
        self.assertIn("NOT CHECKED (server error)", out)
        self.assertIn("1 of 2 addresses exposed", out)
        self.assertIn("1 address(es) NOT CHECKED", code)
        self.assertIn("history too large", code)

    def test_lost_connection_keeps_earlier_results(self):
        FakeElectrum.drops = {m.scripthash(self.spk["P2PKH"])}
        out, code = self.run_main(["P2WPKH", "P2PKH", "P2TR"])
        self.assertEqual(out.count("NOT CHECKED (connection lost)"), 2)
        self.assertIn("0 of 1 addresses exposed", out)
        self.assertIn("2 address(es) NOT CHECKED", code)

    def test_unreachable_server_or_proxy_gives_one_line(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        _, code = self.run_main(["P2WPKH"], "--port", str(closed))
        self.assertIn(f"Can't connect to 127.0.0.1:{closed}", code)
        _, code = self.run_main(["P2WPKH"], "--proxy", f"127.0.0.1:{closed}")
        self.assertIn(f"Can't reach the Tor proxy at 127.0.0.1:{closed}", code)

    def test_reply_with_wrong_id_or_oversize_is_rejected(self):
        self.client.next_id += 1
        good = self.client.f
        for reply in (b'{"id": 999, "result": 1}\n', b"x" * 100):
            self.client.f = mock.Mock(readline=io.BytesIO(reply).readline)
            with mock.patch.object(m, "MAX_REPLY", 50), self.assertRaises(ConnectionError):
                self.client.call("server.ping")
        self.client.f = good

    def test_read_addresses_strips_spaces(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write(f"Address\n  {ADDR['P2TR'][0]} \n{ADDR['P2TR'][0]}\n   \n")
        self.assertEqual(m.read_addresses([f.name]), [ADDR["P2TR"][0]])

    def test_read_addresses_dedups_and_validates_header(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", newline="", delete=False) as f:
            w = csv.writer(f)
            w.writerow(["Date (UTC)", "Output", "Address", "Label", "Value (BTC)"])
            w.writerow(["2024-01-01", "aa:0", ADDR["P2WPKH"][0], "", "0.1"])
            w.writerow(["2024-01-02", "bb:1", ADDR["P2WPKH"][0], "", "0.2"])
            w.writerow(["2024-01-03", "cc:0", ADDR["P2TR"][0], "", "0.3"])
        self.assertEqual(m.read_addresses([f.name]), [ADDR["P2WPKH"][0], ADDR["P2TR"][0]])


if __name__ == "__main__":
    unittest.main()
