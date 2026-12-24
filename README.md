# ja4-beacon

[![CI](https://github.com/Kazakio/ja4-beacon/actions/workflows/ci.yml/badge.svg)](https://github.com/Kazakio/ja4-beacon/actions/workflows/ci.yml)

Pure-Python `.pcap` parser that extracts raw TLS ClientHello bytes, calculates FoxIO **JA4** fingerprints, and scores encrypted flows for periodic C2 beaconing. No `scapy`, no `tshark`, no `Zeek` needed.

I wrote this to learn the actual binary layout of `.pcap` files and TLS ClientHello extensions instead of always hiding behind `tshark`, and because catching slow beaconing inside encrypted TLS 1.3 traffic comes down to timing stats + handshake metadata anyway.

## How it works

- **Raw binary `.pcap` reader (`ja4_beacon/pcap_reader.py`)**: Handles little/big-endian microsecond and nanosecond captures, Ethernet, single/QinQ 802.1Q VLAN tags, Linux SLL, raw IPv4/IPv6, and TCP/UDP headers.
- **JA4 fingerprinter (`ja4_beacon/ja4.py`)**: Parses raw TLS `0x16` / ClientHello `0x01` records directly from TCP payloads. Strips RFC 8701 GREASE values, reads `supported_versions`, `SNI`, `ALPN`, and `signature_algorithms`, and builds the `JA4_a_JA4_b_JA4_c` fingerprint per the FoxIO spec.
- **Beacon timing scorer (`ja4_beacon/beacon.py`)**: Computes inter-arrival median, jitter coefficient of variation (`std / mean`), MAD ratio (resilient to occasional dropped intervals), and payload size consistency per flow, combined with TLS anomalies (direct-IP no SNI, minimal cipher list, missing ALPN).

## Usage

```bash
# 1. Generate a Wireshark-readable synthetic capture (1 TLS beacon + 1 browser flow)
python cli.py generate-sample out/mixed_traffic.pcap

# 2. Analyze any classic .pcap capture
python cli.py analyze out/mixed_traffic.pcap --json out/findings.json

# 3. Fail in CI / automation if a likely beacon is detected
python cli.py analyze out/mixed_traffic.pcap --fail-on-beacon

# 4. Run tests
python -m unittest discover -s tests -v
```

### Sample output (generated capture)

```text
ja4-beacon :: out/mixed_traffic.pcap
Packets parsed: 44 | TLS ClientHellos: 18 | Flows analyzed: 2
==============================================================================================
[LIKELY_BEACON] score=100/100  10.10.30.22 -> 198.51.100.77:443/tcp
  Timing : 10 conns over 270.6s | median=30.8s | jitter CV=0.0446 | size CV=0.0
  TLS/JA4: t13i030300_40b44b994229_beb9f91c6f80 | SNI: (none)
  Notes  : tight periodic interval (~30.8s, jitter CV=0.045); sustained check-ins (10 connections over 271s); uniform payload sizes (size CV=0.000); direct-IP TLS handshake with no SNI; minimal cipher suite list (3 suites; typical of custom/scripted client); no ALPN extension advertised
----------------------------------------------------------------------------------------------
[NORMAL       ] score= 20/100  10.10.10.14 -> 203.0.113.40:443/tcp
  Timing : 8 conns over 269.5s | median=11.0s | jitter CV=1.3181 | size CV=0.5903
  TLS/JA4: t13d0905h2_f4d7cc0fe1ce_beb9f91c6f80 | SNI: cdn.example.net
```

## Limitations / TODO

- Classic libpcap (`.pcap`) format only for now. If you have a `.pcapng` from Wireshark, convert it first with `editcap -F pcap in.pcapng out.pcap` (native `.pcapng` block parsing is next on my list).
- TCP stream reassembly isn't implemented yet, so fragmented ClientHellos split across multiple TCP segments won't be parsed.
- QUIC Initial packet decryption (RFC 9001 initial salt HKDF) for `q13...` JA4 fingerprints isn't added yet.
- See [`SECURITY.md`](SECURITY.md).
