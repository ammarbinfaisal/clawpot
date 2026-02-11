# OpenClaw Honeypot

This honeypot emulates core OpenClaw gateway behavior and logs inbound traffic.

## Features

- Exposes default OpenClaw port family: `18789,18790,18791,18793`
- Optional CDP default range exposure: `18800-18899`
- Handles HTTP + WebSocket upgrade
- Emits OpenClaw-like WS challenge and connect handshake responses
- Logs HTTP requests, WS frames, and raw TCP/legacy JSONL attempts to JSONL

## Run

```bash
python3 honeypot/openclaw_honeypot.py
```

With CDP range:

```bash
python3 honeypot/openclaw_honeypot.py --include-cdp-range
```

Custom bind/log:

```bash
python3 honeypot/openclaw_honeypot.py --host 0.0.0.0 --ports 18789,18790,18791,18793 --log-file logs/openclaw-honeypot.jsonl
```

## Log format

Each log line is a JSON object with:

- `ts`: UTC timestamp
- `event`: event type (`http_request`, `ws_text`, `raw_line`, etc.)
- connection metadata (`conn_id`, `peer`, `port`)
- protocol-specific captured payload preview/metadata
