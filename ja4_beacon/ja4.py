"""Raw TLS ClientHello parser and FoxIO JA4 fingerprint implementation."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import List, Optional


TLS_VERSION_MAP = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
}


def is_grease(val: int) -> bool:
    """RFC 8701 GREASE values follow 0x?A?A where high byte == low byte."""
    return (val & 0x0F0F) == 0x0A0A and (val >> 8) == (val & 0xFF)


@dataclass(frozen=True)
class TlsClientHello:
    ja4: str
    ja4_raw: str
    tls_version: str
    sni: Optional[str]
    alpn: str
    cipher_count: int
    ext_count: int
    ciphers: List[int]
    extensions: List[int]
    sig_algs: List[int]
    notes: List[str]


def _parse_sni_extension(ext_data: bytes) -> Optional[str]:
    if len(ext_data) < 5:
        return None
    list_len = struct.unpack("!H", ext_data[0:2])[0]
    pos = 2
    end = min(len(ext_data), 2 + list_len)
    while pos + 3 <= end:
        name_type = ext_data[pos]
        name_len = struct.unpack("!H", ext_data[pos + 1 : pos + 3])[0]
        pos += 3
        if pos + name_len > end:
            break
        if name_type == 0:
            return ext_data[pos : pos + name_len].decode("ascii", errors="replace")
        pos += name_len
    return None


def _parse_supported_versions(ext_data: bytes) -> List[int]:
    if len(ext_data) < 3:
        return []
    vlen = ext_data[0]
    end = min(len(ext_data), 1 + vlen)
    out: List[int] = []
    pos = 1
    while pos + 2 <= end:
        v = struct.unpack("!H", ext_data[pos : pos + 2])[0]
        if not is_grease(v):
            out.append(v)
        pos += 2
    return out


def _parse_alpn(ext_data: bytes) -> Optional[str]:
    if len(ext_data) < 4:
        return None
    list_len = struct.unpack("!H", ext_data[0:2])[0]
    if 2 + list_len > len(ext_data) or list_len < 2:
        return None
    proto_len = ext_data[2]
    if 3 + proto_len > len(ext_data) or proto_len == 0:
        return None
    first = ext_data[3 : 3 + proto_len].decode("ascii", errors="replace")
    if not first:
        return None
    # Per JA4 spec: first and last char of first ALPN value (or hex fallback if non-alnum).
    if first[0].isalnum() and first[-1].isalnum():
        return f"{first[0]}{first[-1]}"
    raw = ext_data[3 : 3 + proto_len]
    return f"{raw[0]:02x}"[0] + f"{raw[-1]:02x}"[-1]


def _parse_sig_algs(ext_data: bytes) -> List[int]:
    if len(ext_data) < 4:
        return []
    slen = struct.unpack("!H", ext_data[0:2])[0]
    end = min(len(ext_data), 2 + slen)
    out: List[int] = []
    pos = 2
    while pos + 2 <= end:
        val = struct.unpack("!H", ext_data[pos : pos + 2])[0]
        if not is_grease(val):
            out.append(val)
        pos += 2
    return out


def parse_tls_client_hello(payload: bytes, *, proto: str = "t") -> Optional[TlsClientHello]:
    """Parse a raw TLS ClientHello record payload and compute its FoxIO JA4 fingerprint."""
    # TLS record header: type(1)=0x16, record_ver(2), rec_len(2), handshake_type(1)=0x01, hs_len(3)
    if len(payload) < 44:
        return None
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None

    hs_len = int.from_bytes(payload[6:9], "big")
    hs_end = min(len(payload), 9 + hs_len)
    pos = 9

    if pos + 34 > hs_end:
        return None
    legacy_ver = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 34  # 2-byte version + 32-byte client random

    if pos + 1 > hs_end:
        return None
    sess_len = payload[pos]
    pos += 1 + sess_len
    if pos + 2 > hs_end:
        return None

    cipher_bytes_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    if pos + cipher_bytes_len > hs_end or cipher_bytes_len % 2 != 0:
        return None

    ciphers: List[int] = []
    for i in range(0, cipher_bytes_len, 2):
        cid = struct.unpack("!H", payload[pos + i : pos + i + 2])[0]
        if not is_grease(cid):
            ciphers.append(cid)
    pos += cipher_bytes_len

    if pos + 1 > hs_end:
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len

    extensions: List[int] = []
    sni: Optional[str] = None
    alpn_code = "00"
    supported_versions: List[int] = []
    sig_algs: List[int] = []

    if pos + 2 <= hs_end:
        exts_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        exts_end = min(hs_end, pos + exts_len)
        while pos + 4 <= exts_end:
            ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            if pos + ext_len > exts_end:
                break
            ext_data = payload[pos : pos + ext_len]
            pos += ext_len
            if is_grease(ext_type):
                continue
            extensions.append(ext_type)
            if ext_type == 0x0000:
                sni = _parse_sni_extension(ext_data)
            elif ext_type == 0x002B:
                supported_versions = _parse_supported_versions(ext_data)
            elif ext_type == 0x0010:
                parsed_alpn = _parse_alpn(ext_data)
                if parsed_alpn:
                    alpn_code = parsed_alpn
            elif ext_type == 0x000D:
                sig_algs = _parse_sig_algs(ext_data)

    # Determine highest negotiated TLS version.
    best_ver_int = max(supported_versions) if supported_versions else legacy_ver
    tls_ver = TLS_VERSION_MAP.get(best_ver_int, "00")
    sni_flag = "d" if sni else "i"

    ja4_a = f"{proto}{tls_ver}{sni_flag}{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{alpn_code}"

    sorted_ciphers = [f"{c:04x}" for c in sorted(ciphers)]
    cipher_str = ",".join(sorted_ciphers)
    ja4_b = hashlib.sha256(cipher_str.encode("ascii")).hexdigest()[:12] if cipher_str else "000000000000"

    # Per JA4 spec, JA4_c excludes SNI (0x0000) and ALPN (0x0010), sorts extension hex IDs,
    # and appends "_" + wire-order signature algorithms if present.
    filtered_exts = sorted(e for e in extensions if e not in (0x0000, 0x0010))
    ext_str = ",".join(f"{e:04x}" for e in filtered_exts)
    sig_str = ",".join(f"{s:04x}" for s in sig_algs)
    if ext_str and sig_str:
        c_raw = f"{ext_str}_{sig_str}"
    elif ext_str:
        c_raw = ext_str
    elif sig_str:
        c_raw = f"_{sig_str}"
    else:
        c_raw = ""
    ja4_c = hashlib.sha256(c_raw.encode("ascii")).hexdigest()[:12] if c_raw else "000000000000"

    notes: List[str] = []
    if not sni:
        notes.append("missing SNI (direct-IP TLS handshake)")
    if len(ciphers) <= 4:
        notes.append(f"minimal cipher suite list ({len(ciphers)} suites; typical of custom/scripted client)")
    if alpn_code == "00":
        notes.append("no ALPN extension advertised")
    if tls_ver in ("10", "11", "s3"):
        notes.append(f"legacy TLS version ({tls_ver})")

    return TlsClientHello(
        ja4=f"{ja4_a}_{ja4_b}_{ja4_c}",
        ja4_raw=f"{ja4_a}_{cipher_str}_{c_raw}",
        tls_version=tls_ver,
        sni=sni,
        alpn=alpn_code,
        cipher_count=len(ciphers),
        ext_count=len(extensions),
        ciphers=ciphers,
        extensions=extensions,
        sig_algs=sig_algs,
        notes=notes,
    )
