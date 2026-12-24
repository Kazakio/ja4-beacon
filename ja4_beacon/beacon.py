"""Inter-arrival periodicity, jitter, and JA4 anomaly scoring for encrypted C2 beacon hunting."""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ja4_beacon.ja4 import TlsClientHello, parse_tls_client_hello
from ja4_beacon.pcap_reader import PacketRecord


@dataclass
class FlowFinding:
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    connections: int
    duration_s: float
    interval_mean_s: float
    interval_median_s: float
    jitter_cv: float
    mad_ratio: float
    size_cv: float
    ja4_fingerprints: List[str]
    sni_values: List[str]
    beacon_score: int
    verdict: str  # "LIKELY_BEACON" | "SUSPICIOUS" | "NORMAL"
    reasons: List[str] = field(default_factory=list)


def _mad(values: List[float], med: float) -> float:
    return statistics.median(abs(v - med) for v in values)


def analyze_packets(packets: List[PacketRecord]) -> Tuple[List[FlowFinding], int]:
    """Group packets by (src, dst, dst_port, proto) and score encrypted beaconing behavior."""
    # Track connection start timestamps (TCP SYN without ACK, or TLS ClientHello) & packet sizes.
    conn_times: Dict[Tuple[str, str, int, str], List[float]] = defaultdict(list)
    payload_sizes: Dict[Tuple[str, str, int, str], List[int]] = defaultdict(list)
    ja4_seen: Dict[Tuple[str, str, int, str], List[TlsClientHello]] = defaultdict(list)
    seen_ports: Dict[Tuple[str, str, int, str], set[int]] = defaultdict(set)

    tls_count = 0
    for pkt in packets:
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.proto)

        is_syn_only = pkt.proto == "tcp" and (pkt.tcp_flags & 0x12) == 0x02
        ch: Optional[TlsClientHello] = None
        if pkt.proto == "tcp" and pkt.payload and pkt.payload[0] == 0x16:
            ch = parse_tls_client_hello(pkt.payload, proto="t")

        if ch is not None:
            tls_count += 1
            ja4_seen[key].append(ch)
            if pkt.src_port not in seen_ports[key]:
                seen_ports[key].add(pkt.src_port)
                conn_times[key].append(pkt.ts)
            payload_sizes[key].append(len(pkt.payload))
        elif is_syn_only:
            if pkt.src_port not in seen_ports[key]:
                seen_ports[key].add(pkt.src_port)
                conn_times[key].append(pkt.ts)
        elif pkt.proto == "udp" and pkt.payload:
            conn_times[key].append(pkt.ts)
            payload_sizes[key].append(len(pkt.payload))
        elif pkt.payload:
            payload_sizes[key].append(len(pkt.payload))

    findings: List[FlowFinding] = []
    for key, times in conn_times.items():
        src_ip, dst_ip, dst_port, proto = key
        times_sorted = sorted(times)
        n = len(times_sorted)
        deltas = [b - a for a, b in zip(times_sorted, times_sorted[1:]) if b > a]

        duration = times_sorted[-1] - times_sorted[0] if n >= 2 else 0.0
        if deltas:
            mean_dt = statistics.fmean(deltas)
            med_dt = statistics.median(deltas)
            std_dt = statistics.pstdev(deltas) if len(deltas) >= 2 else 0.0
            cv = std_dt / mean_dt if mean_dt > 0 else 1.0
            mad_ratio = _mad(deltas, med_dt) / med_dt if med_dt > 0 else 1.0
        else:
            mean_dt = med_dt = 0.0
            cv = mad_ratio = 1.0

        sizes = payload_sizes.get(key, [])
        if len(sizes) >= 2 and statistics.fmean(sizes) > 0:
            size_cv = statistics.pstdev(sizes) / statistics.fmean(sizes)
        else:
            size_cv = 1.0

        hellos = ja4_seen.get(key, [])
        unique_ja4 = sorted({h.ja4 for h in hellos})
        unique_sni = sorted({h.sni for h in hellos if h.sni})

        score = 0
        reasons: List[str] = []

        if len(deltas) >= 4:
            # Tight periodicity even with small random C2 jitter (e.g., 5% - 20%).
            if cv <= 0.12:
                score += 45
                reasons.append(f"tight periodic interval (~{med_dt:.1f}s, jitter CV={cv:.3f})")
            elif cv <= 0.28:
                score += 32
                reasons.append(f"rhythmic jittered interval (~{med_dt:.1f}s, jitter CV={cv:.3f})")
            elif mad_ratio <= 0.15:
                score += 25
                reasons.append(f"stable median interval (~{med_dt:.1f}s, MAD ratio={mad_ratio:.3f})")

            # Sustained repeat count increases confidence.
            if n >= 8:
                score += 15
                reasons.append(f"sustained check-ins ({n} connections over {duration:.0f}s)")
            elif n >= 5:
                score += 8

            # Consistent payload sizing across check-ins.
            if len(sizes) >= 4 and size_cv <= 0.12:
                score += 15
                reasons.append(f"uniform payload sizes (size CV={size_cv:.3f})")
        else:
            reasons.append(f"only {n} connection(s) observed (insufficient samples for periodicity)")

        # JA4 / TLS fingerprint anomalies add context on top of timing.
        if hellos:
            if len(unique_ja4) == 1 and n >= 5:
                score += 5
            if not unique_sni:
                score += 15
                reasons.append("direct-IP TLS handshake with no SNI")
            sample_notes = sorted({note for h in hellos for note in h.notes if "SNI" not in note})
            if sample_notes:
                score += 10
                reasons.extend(sample_notes)

        score = max(0, min(100, int(round(score))))
        if score >= 65:
            verdict = "LIKELY_BEACON"
        elif score >= 40:
            verdict = "SUSPICIOUS"
        else:
            verdict = "NORMAL"

        findings.append(
            FlowFinding(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto=proto,
                connections=n,
                duration_s=round(duration, 2),
                interval_mean_s=round(mean_dt, 2),
                interval_median_s=round(med_dt, 2),
                jitter_cv=round(cv, 4),
                mad_ratio=round(mad_ratio, 4),
                size_cv=round(size_cv, 4),
                ja4_fingerprints=unique_ja4,
                sni_values=unique_sni,
                beacon_score=score,
                verdict=verdict,
                reasons=reasons,
            )
        )

    findings.sort(key=lambda f: (-f.beacon_score, -f.connections, f.dst_ip))
    return findings, tls_count
