"""Pure-Python binary .pcap parser (Ethernet, 802.1Q VLAN, Linux SLL, IPv4/IPv6, TCP/UDP)."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


PCAP_MAGIC_USEC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_USEC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NSEC_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NSEC_BE = b"\xa1\xb2\x3c\x4d"

DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113


@dataclass(frozen=True)
class PacketRecord:
    ts: float
    src_ip: str
    dst_ip: str
    proto: str  # "tcp" | "udp"
    src_port: int
    dst_port: int
    tcp_flags: int
    payload: bytes
    wire_len: int


def _parse_ip_packet(data: bytes, ts: float, wire_len: int) -> Optional[PacketRecord]:
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        if len(data) < 20:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        total_len = struct.unpack("!H", data[2:4])[0]
        proto_num = data[9]
        src_ip = socket.inet_ntop(socket.AF_INET, data[12:16])
        dst_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
        l4 = data[ihl : min(len(data), total_len)] if total_len >= ihl else data[ihl:]
    elif version == 6:
        if len(data) < 40:
            return None
        payload_len = struct.unpack("!H", data[4:6])[0]
        proto_num = data[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
        l4 = data[40 : 40 + payload_len]
    else:
        return None

    if proto_num == 6:  # TCP
        if len(l4) < 20:
            return None
        src_port, dst_port = struct.unpack("!HH", l4[0:4])
        data_offset = (l4[12] >> 4) * 4
        tcp_flags = l4[13]
        if data_offset < 20 or len(l4) < data_offset:
            return None
        return PacketRecord(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto="tcp",
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            payload=l4[data_offset:],
            wire_len=wire_len,
        )

    if proto_num == 17:  # UDP
        if len(l4) < 8:
            return None
        src_port, dst_port, udp_len = struct.unpack("!HHH", l4[0:6])
        end = min(len(l4), udp_len) if udp_len >= 8 else len(l4)
        return PacketRecord(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto="udp",
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=0,
            payload=l4[8:end],
            wire_len=wire_len,
        )

    return None


def _unwrap_link_layer(frame: bytes, linktype: int) -> Optional[bytes]:
    if linktype == DLT_RAW:
        return frame

    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        # Strip up to two 802.1Q / QinQ VLAN tags if present.
        for _ in range(2):
            if ethertype in (0x8100, 0x88A8) and len(frame) >= offset + 4:
                ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
                offset += 4
            else:
                break
        if ethertype in (0x0800, 0x86DD):
            return frame[offset:]
        return None

    if linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        if ethertype in (0x0800, 0x86DD):
            return frame[16:]
        return None

    return None


def read_pcap(path: Path) -> Iterator[PacketRecord]:
    """Stream TCP/UDP IP packets out of a classic libpcap (.pcap) binary file."""
    blob = path.read_bytes()
    if len(blob) < 24:
        raise ValueError(f"File too small to be a valid .pcap: {path}")

    magic = blob[:4]
    if magic == PCAP_MAGIC_USEC_LE:
        endian, frac_div = "<", 1_000_000.0
    elif magic == PCAP_MAGIC_USEC_BE:
        endian, frac_div = ">", 1_000_000.0
    elif magic == PCAP_MAGIC_NSEC_LE:
        endian, frac_div = "<", 1_000_000_000.0
    elif magic == PCAP_MAGIC_NSEC_BE:
        endian, frac_div = ">", 1_000_000_000.0
    else:
        raise ValueError(
            f"Unsupported pcap magic {magic.hex()} (expected classic .pcap; convert .pcapng with editcap -F pcap)"
        )

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack(
        f"{endian}HHiiii", blob[4:24]
    )

    pos = 24
    total = len(blob)
    pkt_hdr_fmt = f"{endian}IIII"
    while pos + 16 <= total:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(pkt_hdr_fmt, blob[pos : pos + 16])
        pos += 16
        if pos + incl_len > total:
            break
        raw_frame = blob[pos : pos + incl_len]
        pos += incl_len

        ip_bytes = _unwrap_link_layer(raw_frame, linktype)
        if not ip_bytes:
            continue
        pkt = _parse_ip_packet(ip_bytes, ts_sec + (ts_sub / frac_div), orig_len)
        if pkt is not None:
            yield pkt
