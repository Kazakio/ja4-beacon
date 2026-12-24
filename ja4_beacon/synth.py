"""Deterministic synthetic .pcap builder (Ethernet + IPv4 + TCP + real TLS 1.3 ClientHello bytes).

Used by unit tests and `cli.py generate-sample` so anyone can test JA4 parsing and C2
beacon detection offline (or open the generated capture in Wireshark) without needing
live malware traffic.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import List, Optional, Tuple


def _build_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_tls_client_hello(
    *,
    sni: Optional[str] = None,
    ciphers: Optional[List[int]] = None,
    alpn: Optional[List[str]] = None,
    tls13: bool = True,
    grease: bool = False,
    sig_algs: Optional[List[int]] = None,
) -> bytes:
    """Assemble a spec-valid TLS ClientHello record payload."""
    cipher_list = list(ciphers or [0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B])
    if grease:
        cipher_list = [0x0A0A] + cipher_list

    exts: List[bytes] = []
    if grease:
        exts.append(_build_ext(0x1A1A, b""))

    if sni:
        host_b = sni.encode("ascii")
        entry = struct.pack("!BH", 0, len(host_b)) + host_b
        exts.append(_build_ext(0x0000, struct.pack("!H", len(entry)) + entry))

    if alpn:
        proto_bytes = b"".join(struct.pack("!B", len(p)) + p.encode("ascii") for p in alpn)
        exts.append(_build_ext(0x0010, struct.pack("!H", len(proto_bytes)) + proto_bytes))

    if tls13:
        vers = [0x0304, 0x0303]
        if grease:
            vers = [0x2A2A] + vers
        ver_body = b"".join(struct.pack("!H", v) for v in vers)
        exts.append(_build_ext(0x002B, struct.pack("!B", len(ver_body)) + ver_body))

    sigs = sig_algs if sig_algs is not None else [0x0403, 0x0804, 0x0401]
    if sigs:
        sig_body = b"".join(struct.pack("!H", s) for s in sigs)
        exts.append(_build_ext(0x000D, struct.pack("!H", len(sig_body)) + sig_body))

    # Supported groups (0x000a) so browser-like profiles look realistic.
    groups = struct.pack("!HHH", 4, 0x001D, 0x0017)
    exts.append(_build_ext(0x000A, groups))

    ext_blob = b"".join(exts)
    cipher_blob = b"".join(struct.pack("!H", c) for c in cipher_list)

    body = (
        struct.pack("!H", 0x0303)  # legacy version TLS 1.2
        + (b"\x42" * 32)  # client random
        + b"\x00"  # session_id len
        + struct.pack("!H", len(cipher_blob))
        + cipher_blob
        + b"\x01\x00"  # compression methods: null
        + struct.pack("!H", len(ext_blob))
        + ext_blob
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    return record


def _ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    tcp_flags: int = 0x18,
    vlan_id: Optional[int] = None,
) -> bytes:
    eth_dst = b"\x00\x11\x22\x33\x44\x55"
    eth_src = b"\x66\x77\x88\x99\xaa\xbb"
    if vlan_id is not None:
        eth = eth_dst + eth_src + struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, 0x0800)
    else:
        eth = eth_dst + eth_src + struct.pack("!H", 0x0800)

    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        1,
        (5 << 4),  # 20-byte header
        tcp_flags,
        65535,
        0,
        0,
    )
    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        6,  # TCP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def write_pcap(path: Path, frames: List[Tuple[float, bytes]]) -> None:
    """Write classic little-endian microsecond libpcap (.pcap) file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Global header: magic, v2.4, zone, sigfigs, snaplen, DLT_EN10MB (1)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for ts, frame in sorted(frames, key=lambda x: x[0]):
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def generate_mixed_sample_pcap(path: Path) -> Path:
    """Create a realistic sample capture containing 1 TLS beacon + 1 irregular browser flow."""
    base_ts = 1766592000.0
    frames: List[Tuple[float, bytes]] = []

    # 1) Stealth TLS 1.3 C2 beacon every ~30s (+/- small deterministic jitter),
    #    direct IP (no SNI), minimal cipher list, no ALPN, tagged on VLAN 30.
    beacon_hello = build_tls_client_hello(
        sni=None,
        ciphers=[0x1301, 0x1302, 0xC02F],
        alpn=None,
        tls13=True,
        grease=False,
    )
    jitter_offsets = [0.0, 0.8, -0.6, 1.1, -0.9, 0.4, -0.5, 0.9, -0.3, 0.6]
    t = base_ts
    for i, jit in enumerate(jitter_offsets):
        ts = t + jit
        sport = 49152 + i
        frames.append((ts, _ipv4_tcp_frame("10.10.30.22", "198.51.100.77", sport, 443, b"", tcp_flags=0x02, vlan_id=30)))
        frames.append((ts + 0.02, _ipv4_tcp_frame("10.10.30.22", "198.51.100.77", sport, 443, beacon_hello, tcp_flags=0x18, vlan_id=30)))
        t += 30.0

    # 2) Normal browser-like HTTPS traffic with irregular human intervals, GREASE, SNI, ALPN h2.
    browser_hello = build_tls_client_hello(
        sni="cdn.example.net",
        ciphers=[0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC013, 0xC014],
        alpn=["h2", "http/1.1"],
        tls13=True,
        grease=True,
    )
    human_deltas = [0.0, 2.5, 19.0, 3.2, 87.4, 11.0, 142.3, 4.1]
    t = base_ts + 5.0
    for i, dt in enumerate(human_deltas):
        t += dt
        sport = 52000 + i
        frames.append((t, _ipv4_tcp_frame("10.10.10.14", "203.0.113.40", sport, 443, b"", tcp_flags=0x02)))
        frames.append((t + 0.03, _ipv4_tcp_frame("10.10.10.14", "203.0.113.40", sport, 443, browser_hello, tcp_flags=0x18)))
        # Variable encrypted response/data bursts
        frames.append((t + 0.15, _ipv4_tcp_frame("10.10.10.14", "203.0.113.40", sport, 443, b"X" * (120 + (i * 97) % 500))))

    write_pcap(path, frames)
    return path
