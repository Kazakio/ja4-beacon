#!/usr/bin/env python3
"""ja4-beacon CLI: pure-Python .pcap JA4 fingerprinter and encrypted C2 beacon detector."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional

from ja4_beacon.beacon import FlowFinding, analyze_packets
from ja4_beacon.pcap_reader import read_pcap
from ja4_beacon.synth import generate_mixed_sample_pcap


def format_report(pcap_path: Path, pkt_count: int, tls_count: int, findings: List[FlowFinding]) -> str:
    lines = [
        f"ja4-beacon :: {pcap_path}",
        f"Packets parsed: {pkt_count} | TLS ClientHellos: {tls_count} | Flows analyzed: {len(findings)}",
        "=" * 94,
    ]
    if not findings:
        lines.append("No TCP/UDP flows found.")
        return "\n".join(lines)

    for f in findings:
        ja4_str = ", ".join(f.ja4_fingerprints) if f.ja4_fingerprints else "none"
        sni_str = ", ".join(f.sni_values) if f.sni_values else "(none)"
        lines.append(
            f"[{f.verdict:<13}] score={f.beacon_score:3d}/100  {f.src_ip} -> {f.dst_ip}:{f.dst_port}/{f.proto}"
        )
        lines.append(
            f"  Timing : {f.connections} conns over {f.duration_s}s | median={f.interval_median_s}s | jitter CV={f.jitter_cv} | size CV={f.size_cv}"
        )
        lines.append(f"  TLS/JA4: {ja4_str} | SNI: {sni_str}")
        if f.reasons:
            lines.append("  Notes  : " + "; ".join(f.reasons))
        lines.append("-" * 94)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze", help="Analyze a classic .pcap capture for JA4 fingerprints & C2 beacons")
    p_an.add_argument("pcap", type=Path, help="Path to .pcap file")
    p_an.add_argument("--json", dest="json_out", type=Path, help="Export structured findings as JSON")
    p_an.add_argument("--min-score", type=int, default=0, help="Only show flows at or above this beacon score")
    p_an.add_argument("--fail-on-beacon", action="store_true", help="Exit 1 if any LIKELY_BEACON flow is found")

    p_gen = sub.add_parser("generate-sample", help="Generate a synthetic Wireshark-readable .pcap for offline testing")
    p_gen.add_argument("output", type=Path, help="Destination .pcap path (e.g. out/mixed_traffic.pcap)")

    args = ap.parse_args(argv)

    if args.cmd == "generate-sample":
        out = generate_mixed_sample_pcap(args.output)
        print(f"Generated synthetic capture -> {out}")
        return 0

    if not args.pcap.exists():
        print(f"ERROR: pcap file not found: {args.pcap}", file=sys.stderr)
        return 2

    packets = list(read_pcap(args.pcap))
    findings, tls_count = analyze_packets(packets)
    filtered = [f for f in findings if f.beacon_score >= args.min_score]

    print(format_report(args.pcap, len(packets), tls_count, filtered))

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "source": str(args.pcap),
            "packets_parsed": len(packets),
            "tls_client_hellos": tls_count,
            "flows": [asdict(f) for f in filtered],
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.fail_on_beacon and any(f.verdict == "LIKELY_BEACON" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
