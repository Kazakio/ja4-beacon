"""Unit tests for raw .pcap parsing, FoxIO JA4 calculation, and beacon timing math."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ja4_beacon.beacon import analyze_packets
from ja4_beacon.ja4 import is_grease, parse_tls_client_hello
from ja4_beacon.pcap_reader import read_pcap
from ja4_beacon.synth import build_tls_client_hello, generate_mixed_sample_pcap


class TestJa4AndBeacon(unittest.TestCase):
    def test_grease_detection_and_ja4_format(self) -> None:
        self.assertTrue(is_grease(0x0A0A))
        self.assertTrue(is_grease(0xFAFA))
        self.assertFalse(is_grease(0x1301))

        # Two ClientHellos with different GREASE values and different cipher order must yield the SAME JA4.
        ch1 = build_tls_client_hello(
            sni="api.example.com",
            ciphers=[0x1301, 0x1302, 0x1303, 0xC02F],
            alpn=["h2", "http/1.1"],
            tls13=True,
            grease=True,
        )
        ch2 = build_tls_client_hello(
            sni="api.example.com",
            ciphers=[0xC02F, 0x1303, 0x1302, 0x1301],
            alpn=["h2", "http/1.1"],
            tls13=True,
            grease=False,
        )
        p1 = parse_tls_client_hello(ch1)
        p2 = parse_tls_client_hello(ch2)
        self.assertIsNotNone(p1)
        self.assertIsNotNone(p2)
        assert p1 is not None and p2 is not None
        self.assertEqual(p1.ja4, p2.ja4)
        self.assertTrue(p1.ja4.startswith("t13d0405h2_"))
        self.assertEqual(p1.sni, "api.example.com")

    def test_synthetic_pcap_separates_beacon_from_browser_traffic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "mixed.pcap"
            generate_mixed_sample_pcap(pcap_path)

            pkts = list(read_pcap(pcap_path))
            self.assertGreater(len(pkts), 20)

            findings, tls_count = analyze_packets(pkts)
            self.assertEqual(tls_count, 18)
            self.assertEqual(len(findings), 2)

            top = findings[0]
            normal = findings[1]
            self.assertEqual(top.dst_ip, "198.51.100.77")
            self.assertEqual(top.verdict, "LIKELY_BEACON")
            self.assertGreaterEqual(top.beacon_score, 75)
            self.assertLess(top.jitter_cv, 0.1)
            self.assertEqual(top.sni_values, [])

            self.assertEqual(normal.dst_ip, "203.0.113.40")
            self.assertEqual(normal.verdict, "NORMAL")
            self.assertEqual(normal.sni_values, ["cdn.example.net"])


if __name__ == "__main__":
    unittest.main()
