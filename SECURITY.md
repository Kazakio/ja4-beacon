# Security Policy

`ja4-beacon` is an offline defensive PCAP analysis tool. It never opens network sockets or sends traffic.

- Do not commit real enterprise or personal `.pcap` files into git (`*.pcap` is ignored in `.gitignore`).
- Beacon scoring is heuristic; always correlate high-scoring flows with endpoint telemetry and DNS/proxy logs before taking containment action.
