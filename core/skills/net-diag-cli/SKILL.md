---
name: net-diag-cli
description: "Zero-dependency stdlib --json CLI for network env, DNS/TCP/TLS/HTTP/WS probes, LAN checks, log-storm, subscribe-audit, and triage."
---

# net-diag-cli

Deterministic Python 3.10+ stdlib-only CLI (`scripts/net_diag.py`) for read-only network forensics, proxy vs direct latency comparisons, and log-storm clustering.

## CLI Invocation

```bash
# 1. Inspect local routes, tunnels (utun/Tailscale), proxies, fake-IP, and metered hints
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" env --json

# 2. Probe DNS, TCP, TLS, and HTTP HEAD or RFC 6455 WebSocket upgrade (direct | proxy | both)
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" \
  probe --target <host|url> [--mode direct|proxy|both] [--ws] [--timeout 5.0] --json

# 3. Read-only local subnet summary, listening TCP ports, and bounded peer RTT checks
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" \
  lan [--subnet auto|<cidr>] [--ports 22,80,443] [--peers <csv>] [--timeout 1.5] --json

# 4. Streaming log-storm clustering with redaction and window burst detection
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" \
  log-storm --input <log_path> [--window-sec 60] [--max-events 40] [--max-bytes 67108864] --json

# 5. Audit subscribe telemetry (legacy stderr or PobTelemetry v1 NDJSON) for fan-out storms and slow/oversized opens
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" \
  subscribe-audit --input <log_path> [--format auto|stderr|ndjson] [--window-sec 3] [--fanout-threshold 3] \
  [--slow-ms 500] [--max-bytes 262144] [--max-snapshot-ratio 0.8] --json

# 6. One-shot triage combining env + optional probe + optional log-storm/subscribe-audit
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/net-diag-cli/scripts/net_diag.py" \
  doctor [--target <url>] [--log <path>] [--mode direct|proxy|both] [--ws] [--window-sec 60] --json
```

## Root-Cause Tags

- `P0`: `DNS_FAILURE`, `TLS_CERT_EXPIRED`, `TLS_VERIFY_FAILED`, `RECONNECT_STORM_DETECTED`
- `P1`: `HANDSHAKE_TIMEOUT_BURST`, `AUTH_EXPIRED_DETECTED`, `CF_52X_DETECTED`, `HTTP_5XX_BURST`, `HIGH_TTFB_PROXY_OVERHEAD`, `TLS_CERT_EXPIRING`, `TLS_HANDSHAKE_FAILED`, `TCP_CONNECT_FAILED`, `HTTP_ERROR_STATUS`, `WS_UPGRADE_FAILED`, `PEER_PORT_UNREACHABLE`, `RECONNECT_SUBSCRIBE_FANOUT`, `SLOW_SESSION_OPEN`
- `P2`: `FAKE_IP_PROXY_ROUTE`, `FAKE_IP_DNS_DETECTED`, `CELLULAR_HOTSPOT_EXPENSIVE`, `HIGH_FULL_SNAPSHOT_RATIO`

## Safety Boundaries

- Read-only and zero external dependencies; never executes `shell=True`.
- Strict TLS certificate verification is always enabled.
- Bounded LAN probing: max 32 peers, 16 ports, and 64 total probe pairs (no subnet sweeping).
- Input logs reject `..` traversal, symlinks (`os.lstat` + `O_NOFOLLOW`), and non-regular files, and stream with line/byte caps.
- Deterministic redaction strips `Bearer`, `Authorization`, `Cookie`, secret key-value/JSON pairs, known token prefixes, and local home paths before output.

## Exit Codes

- `0`: Healthy / no anomalies detected.
- `1`: Fail-closed input, path, cap, or runtime error.
- `2`: Network anomaly or storm threshold triggered.
