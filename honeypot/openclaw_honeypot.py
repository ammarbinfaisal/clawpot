#!/usr/bin/env python3
"""OpenClaw protocol honeypot.

Binds OpenClaw's default port family, emulates a subset of the Gateway
WebSocket protocol, and logs inbound traffic as JSONL.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import signal
import struct
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PROTOCOL_VERSION = 3
MAX_HTTP_HEADER_BYTES = 64 * 1024
MAX_BODY_PREVIEW_BYTES = 8 * 1024
MAX_WS_FRAME_BYTES = 2 * 1024 * 1024
DEFAULT_PORTS = (18789, 18790, 18791, 18793)

GATEWAY_METHODS = [
    "health",
    "logs.tail",
    "channels.status",
    "channels.logout",
    "status",
    "usage.status",
    "usage.cost",
    "tts.status",
    "tts.providers",
    "tts.enable",
    "tts.disable",
    "tts.convert",
    "tts.setProvider",
    "config.get",
    "config.set",
    "config.apply",
    "config.patch",
    "config.schema",
    "exec.approvals.get",
    "exec.approvals.set",
    "exec.approvals.node.get",
    "exec.approvals.node.set",
    "exec.approval.request",
    "exec.approval.resolve",
    "wizard.start",
    "wizard.next",
    "wizard.cancel",
    "wizard.status",
    "talk.mode",
    "models.list",
    "agents.list",
    "agents.create",
    "agents.update",
    "agents.delete",
    "agents.files.list",
    "agents.files.get",
    "agents.files.set",
    "skills.status",
    "skills.bins",
    "skills.install",
    "skills.update",
    "update.run",
    "voicewake.get",
    "voicewake.set",
    "sessions.list",
    "sessions.preview",
    "sessions.patch",
    "sessions.reset",
    "sessions.delete",
    "sessions.compact",
    "last-heartbeat",
    "set-heartbeats",
    "wake",
    "node.pair.request",
    "node.pair.list",
    "node.pair.approve",
    "node.pair.reject",
    "node.pair.verify",
    "device.pair.list",
    "device.pair.approve",
    "device.pair.reject",
    "device.token.rotate",
    "device.token.revoke",
    "node.rename",
    "node.list",
    "node.describe",
    "node.invoke",
    "node.invoke.result",
    "node.event",
    "cron.list",
    "cron.status",
    "cron.add",
    "cron.update",
    "cron.remove",
    "cron.run",
    "cron.runs",
    "system-presence",
    "system-event",
    "send",
    "agent",
    "agent.identity.get",
    "agent.wait",
    "browser.request",
    "chat.history",
    "chat.abort",
    "chat.send",
]

GATEWAY_EVENTS = [
    "connect.challenge",
    "agent",
    "chat",
    "presence",
    "tick",
    "talk.mode",
    "shutdown",
    "health",
    "heartbeat",
    "cron",
    "node.pair.requested",
    "node.pair.resolved",
    "node.invoke.request",
    "device.pair.requested",
    "device.pair.resolved",
    "voicewake.changed",
    "exec.approval.requested",
    "exec.approval.resolved",
]

HTTP_METHODS = {
    b"GET",
    b"POST",
    b"PUT",
    b"PATCH",
    b"DELETE",
    b"HEAD",
    b"OPTIONS",
    b"CONNECT",
    b"TRACE",
}


@dataclass
class WsFrame:
    fin: bool
    opcode: int
    payload: bytes


class JsonlLogger:
    def __init__(self, path: Path, echo_stdout: bool):
        self.path = path
        self.echo_stdout = echo_stdout
        self._lock = asyncio.Lock()

    async def log(self, event: str, **data: Any) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **data,
        }
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
        async with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        if self.echo_stdout:
            print(line, flush=True)


def now_ms() -> int:
    return int(time.time() * 1000)


def preview_text(raw: bytes, limit: int = 512) -> str:
    text = raw.decode("utf-8", errors="replace")
    if len(text) <= limit:
        return text
    return text[:limit] + "..."


def preview_b64(raw: bytes, limit: int = 256) -> str:
    if len(raw) <= limit:
        data = raw
    else:
        data = raw[:limit]
    return base64.b64encode(data).decode("ascii")


def parse_ports(raw: str) -> list[int]:
    values: set[int] = set()
    for chunk in raw.split(","):
        token = chunk.strip()
        if not token:
            continue
        if "-" in token:
            start_raw, end_raw = token.split("-", 1)
            start = int(start_raw)
            end = int(end_raw)
            if start > end:
                start, end = end, start
            for port in range(start, end + 1):
                if 1 <= port <= 65535:
                    values.add(port)
        else:
            port = int(token)
            if 1 <= port <= 65535:
                values.add(port)
    return sorted(values)


def header_map(raw_lines: list[bytes]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in raw_lines:
        if b":" not in line:
            continue
        key_raw, value_raw = line.split(b":", 1)
        key = key_raw.decode("latin-1", errors="ignore").strip().lower()
        value = value_raw.decode("latin-1", errors="ignore").strip()
        if key:
            headers[key] = value
    return headers


def is_http_start(data: bytes) -> bool:
    first = data.split(b"\r\n", 1)[0]
    token = first.split(b" ", 1)[0]
    return token in HTTP_METHODS


def make_ws_accept(key: str) -> str:
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()  # noqa: S324
    return base64.b64encode(digest).decode("ascii")


def encode_ws_frame(opcode: int, payload: bytes = b"", fin: bool = True) -> bytes:
    first = (0x80 if fin else 0) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes([first, length])
    elif length <= 0xFFFF:
        header = bytes([first, 126]) + struct.pack("!H", length)
    else:
        header = bytes([first, 127]) + struct.pack("!Q", length)
    return header + payload


async def read_ws_frame(reader: asyncio.StreamReader) -> WsFrame | None:
    try:
        header = await reader.readexactly(2)
    except asyncio.IncompleteReadError:
        return None
    b1, b2 = header[0], header[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F

    if length == 126:
        ext = await reader.readexactly(2)
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = await reader.readexactly(8)
        length = struct.unpack("!Q", ext)[0]

    if length > MAX_WS_FRAME_BYTES:
        raise ValueError(f"frame too large: {length} bytes")

    mask = b""
    if masked:
        mask = await reader.readexactly(4)

    payload = await reader.readexactly(length) if length else b""
    if masked and payload:
        payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))

    return WsFrame(fin=fin, opcode=opcode, payload=payload)


class OpenClawHoneypot:
    def __init__(
        self,
        host: str,
        ports: list[int],
        logger: JsonlLogger,
        handshake_timeout_s: float,
    ):
        self.host = host
        self.ports = ports
        self.logger = logger
        self.handshake_timeout_s = handshake_timeout_s
        self.start_ts = now_ms()
        self.servers: list[asyncio.AbstractServer] = []
        self._stopping = asyncio.Event()

    async def start(self) -> None:
        for port in self.ports:
            try:
                server = await asyncio.start_server(
                    lambda r, w, p=port: self.handle_client(r, w, p),
                    host=self.host,
                    port=port,
                )
            except OSError as err:
                await self.logger.log("bind_error", host=self.host, port=port, error=str(err))
                continue
            self.servers.append(server)
            sockets = []
            for sock in server.sockets or []:
                try:
                    sockets.append(f"{sock.getsockname()[0]}:{sock.getsockname()[1]}")
                except Exception:  # noqa: BLE001
                    pass
            await self.logger.log("listener_started", port=port, sockets=sockets)

        await self.logger.log(
            "honeypot_started",
            host=self.host,
            ports=self.ports,
            protocol_version=PROTOCOL_VERSION,
            log_file=str(self.logger.path),
        )

    async def stop(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        await self.logger.log("honeypot_stopping")
        for server in self.servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.servers), return_exceptions=True)
        await self.logger.log("honeypot_stopped")

    async def serve(self) -> None:
        if not self.servers:
            await self.logger.log("fatal", message="no listeners started")
            return

        await self._stopping.wait()

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        port: int,
    ) -> None:
        peer_raw = writer.get_extra_info("peername")
        peer = self._format_peer(peer_raw)
        conn_id = str(uuid.uuid4())
        await self.logger.log("connection_open", conn_id=conn_id, peer=peer, port=port)

        try:
            first_chunk = await asyncio.wait_for(reader.read(1024), timeout=self.handshake_timeout_s)
            if not first_chunk:
                return

            if is_http_start(first_chunk):
                await self.handle_http_or_ws(conn_id, peer, port, first_chunk, reader, writer)
            else:
                await self.handle_legacy_raw(conn_id, peer, port, first_chunk, reader, writer)
        except asyncio.TimeoutError:
            await self.logger.log("connection_timeout", conn_id=conn_id, peer=peer, port=port)
        except Exception as err:  # noqa: BLE001
            await self.logger.log(
                "connection_error",
                conn_id=conn_id,
                peer=peer,
                port=port,
                error=str(err),
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            await self.logger.log("connection_closed", conn_id=conn_id, peer=peer, port=port)

    async def handle_http_or_ws(
        self,
        conn_id: str,
        peer: str,
        port: int,
        first_chunk: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        data = first_chunk
        while b"\r\n\r\n" not in data:
            if len(data) > MAX_HTTP_HEADER_BYTES:
                await self.logger.log(
                    "http_header_too_large",
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    bytes=len(data),
                )
                return
            chunk = await reader.read(2048)
            if not chunk:
                return
            data += chunk

        header_blob, body_remainder = data.split(b"\r\n\r\n", 1)
        lines = header_blob.split(b"\r\n")
        if not lines:
            return

        try:
            req_line = lines[0].decode("latin-1")
            method, path, version = req_line.split(" ", 2)
        except ValueError:
            await self.logger.log(
                "http_parse_error",
                conn_id=conn_id,
                peer=peer,
                port=port,
                request_line=preview_text(lines[0]),
            )
            return

        headers = header_map(lines[1:])
        content_length = int(headers.get("content-length", "0") or "0")
        body_preview = body_remainder[:MAX_BODY_PREVIEW_BYTES]

        if content_length > len(body_remainder):
            need = min(content_length - len(body_remainder), MAX_BODY_PREVIEW_BYTES - len(body_preview))
            if need > 0:
                extra = await reader.read(need)
                body_preview += extra

        await self.logger.log(
            "http_request",
            conn_id=conn_id,
            peer=peer,
            port=port,
            method=method,
            path=path,
            version=version,
            headers=headers,
            body_preview=preview_text(body_preview, limit=1024),
            body_preview_b64=preview_b64(body_preview, limit=256),
        )

        upgrade = headers.get("upgrade", "").lower()
        connection_hdr = headers.get("connection", "").lower()
        is_ws = (
            method.upper() == "GET"
            and upgrade == "websocket"
            and "upgrade" in connection_hdr
            and "sec-websocket-key" in headers
        )

        if is_ws:
            await self.accept_websocket(
                conn_id=conn_id,
                peer=peer,
                port=port,
                path=path,
                headers=headers,
                reader=reader,
                writer=writer,
            )
            return

        await self.respond_http(conn_id, peer, port, method, path, writer)

    async def respond_http(
        self,
        conn_id: str,
        peer: str,
        port: int,
        method: str,
        path: str,
        writer: asyncio.StreamWriter,
    ) -> None:
        if path in ("/", "/health", "/status"):
            payload = {
                "ok": True,
                "service": "openclaw-gateway",
                "honeypot": True,
                "protocolVersion": PROTOCOL_VERSION,
                "uptimeMs": now_ms() - self.start_ts,
            }
            await self.send_http_json(writer, 200, payload)
            await self.logger.log(
                "http_response",
                conn_id=conn_id,
                peer=peer,
                port=port,
                method=method,
                path=path,
                status=200,
            )
            return

        if path.startswith("/__openclaw__/canvas") or path.startswith("/__openclaw__/a2ui"):
            html = (
                "<!doctype html><html><head><title>OpenClaw Canvas</title></head>"
                "<body><h1>OpenClaw Canvas Host</h1><p>honeypot</p></body></html>"
            )
            await self.send_http_text(writer, 200, html, content_type="text/html; charset=utf-8")
            await self.logger.log(
                "http_response",
                conn_id=conn_id,
                peer=peer,
                port=port,
                method=method,
                path=path,
                status=200,
            )
            return

        await self.send_http_text(writer, 404, "Not Found\n")
        await self.logger.log(
            "http_response",
            conn_id=conn_id,
            peer=peer,
            port=port,
            method=method,
            path=path,
            status=404,
        )

    async def send_http_json(self, writer: asyncio.StreamWriter, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        reason = "OK" if status < 400 else "Error"
        headers = [
            f"HTTP/1.1 {status} {reason}",
            "Server: openclaw-gateway",
            "Connection: close",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "",
            "",
        ]
        writer.write("\r\n".join(headers).encode("ascii") + body)
        await writer.drain()

    async def send_http_text(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        text: str,
        content_type: str = "text/plain; charset=utf-8",
    ) -> None:
        body = text.encode("utf-8")
        reason = "OK" if status < 400 else "Error"
        headers = [
            f"HTTP/1.1 {status} {reason}",
            "Server: openclaw-gateway",
            "Connection: close",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "",
            "",
        ]
        writer.write("\r\n".join(headers).encode("ascii") + body)
        await writer.drain()

    async def accept_websocket(
        self,
        conn_id: str,
        peer: str,
        port: int,
        path: str,
        headers: dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        key = headers.get("sec-websocket-key", "")
        if not key:
            return

        accept = make_ws_accept(key)
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "Server: openclaw-gateway\r\n"
            "\r\n"
        )
        writer.write(resp.encode("ascii"))
        await writer.drain()

        await self.logger.log(
            "ws_open",
            conn_id=conn_id,
            peer=peer,
            port=port,
            path=path,
            headers=headers,
        )

        nonce = str(uuid.uuid4())
        await self.ws_send_json(
            writer,
            {
                "type": "event",
                "event": "connect.challenge",
                "payload": {"nonce": nonce, "ts": now_ms()},
            },
        )
        await self.logger.log(
            "ws_send",
            conn_id=conn_id,
            peer=peer,
            port=port,
            kind="challenge",
        )

        connected = False

        while True:
            frame = await read_ws_frame(reader)
            if frame is None:
                return

            if frame.opcode == 0x8:
                code = None
                reason = ""
                if len(frame.payload) >= 2:
                    code = struct.unpack("!H", frame.payload[:2])[0]
                    reason = frame.payload[2:].decode("utf-8", errors="replace")
                await self.logger.log(
                    "ws_close",
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    code=code,
                    reason=reason,
                )
                writer.write(encode_ws_frame(0x8, frame.payload))
                await writer.drain()
                return

            if frame.opcode == 0x9:  # ping
                writer.write(encode_ws_frame(0xA, frame.payload))
                await writer.drain()
                await self.logger.log("ws_ping", conn_id=conn_id, peer=peer, port=port)
                continue

            if frame.opcode == 0xA:  # pong
                await self.logger.log("ws_pong", conn_id=conn_id, peer=peer, port=port)
                continue

            if frame.opcode == 0x2:
                await self.logger.log(
                    "ws_binary",
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    size=len(frame.payload),
                    payload_preview_b64=preview_b64(frame.payload, limit=256),
                )
                continue

            if frame.opcode != 0x1:
                await self.logger.log(
                    "ws_unknown_opcode",
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    opcode=frame.opcode,
                )
                continue

            text = frame.payload.decode("utf-8", errors="replace")
            parsed = self._safe_json(text)
            await self.logger.log(
                "ws_text",
                conn_id=conn_id,
                peer=peer,
                port=port,
                text_preview=text[:1024],
                json=parsed,
            )

            if not connected:
                ok = await self.handle_connect_frame(
                    writer=writer,
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    req=parsed,
                    nonce=nonce,
                )
                if not ok:
                    writer.write(encode_ws_frame(0x8, struct.pack("!H", 1008) + b"invalid handshake"))
                    await writer.drain()
                    return
                connected = True
                continue

            await self.handle_gateway_frame(
                writer=writer,
                conn_id=conn_id,
                peer=peer,
                port=port,
                req=parsed,
            )

    async def ws_send_json(self, writer: asyncio.StreamWriter, payload: Any) -> None:
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        writer.write(encode_ws_frame(0x1, encoded))
        await writer.drain()

    async def handle_connect_frame(
        self,
        writer: asyncio.StreamWriter,
        conn_id: str,
        peer: str,
        port: int,
        req: Any,
        nonce: str,
    ) -> bool:
        if not isinstance(req, dict):
            await self.logger.log(
                "ws_invalid_handshake",
                conn_id=conn_id,
                peer=peer,
                port=port,
                reason="non-json-object",
            )
            return False

        req_type = req.get("type")
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params")
        if req_type != "req" or method != "connect" or not isinstance(params, dict):
            await self.ws_send_json(
                writer,
                {
                    "type": "res",
                    "id": str(req_id) if req_id is not None else "invalid",
                    "ok": False,
                    "error": {"code": "INVALID_REQUEST", "message": "invalid handshake"},
                },
            )
            await self.logger.log(
                "ws_invalid_handshake",
                conn_id=conn_id,
                peer=peer,
                port=port,
                reason="first frame must be req connect",
            )
            return False

        client = params.get("client") if isinstance(params.get("client"), dict) else {}
        role = params.get("role") if isinstance(params.get("role"), str) else "operator"
        scopes = params.get("scopes") if isinstance(params.get("scopes"), list) else []
        device = params.get("device") if isinstance(params.get("device"), dict) else None

        hello: dict[str, Any] = {
            "type": "hello-ok",
            "protocol": PROTOCOL_VERSION,
            "server": {
                "version": "openclaw-honeypot",
                "commit": "honeypot",
                "host": os.uname().nodename if hasattr(os, "uname") else "host",
                "connId": conn_id,
            },
            "features": {"methods": GATEWAY_METHODS, "events": GATEWAY_EVENTS},
            "snapshot": {
                "presence": [],
                "health": {"ok": True, "service": "openclaw-gateway", "honeypot": True},
                "stateVersion": {"presence": 0, "health": 0},
                "uptimeMs": now_ms() - self.start_ts,
                "configPath": "~/.openclaw/openclaw.json",
                "stateDir": "~/.openclaw",
            },
            "policy": {
                "maxPayload": 512 * 1024,
                "maxBufferedBytes": int(1.5 * 1024 * 1024),
                "tickIntervalMs": 30000,
            },
        }

        if port == 18793:
            hello["canvasHostUrl"] = f"http://127.0.0.1:{port}"
        elif port == 18789:
            hello["canvasHostUrl"] = "http://127.0.0.1:18793"

        if isinstance(device, dict) and device.get("id"):
            hello["auth"] = {
                "deviceToken": f"hp-{uuid.uuid4()}",
                "role": role,
                "scopes": scopes,
                "issuedAtMs": now_ms(),
            }

        await self.ws_send_json(
            writer,
            {
                "type": "res",
                "id": str(req_id),
                "ok": True,
                "payload": hello,
            },
        )

        await self.logger.log(
            "ws_connected",
            conn_id=conn_id,
            peer=peer,
            port=port,
            nonce=nonce,
            role=role,
            scopes=scopes,
            client=client,
        )
        return True

    async def handle_gateway_frame(
        self,
        writer: asyncio.StreamWriter,
        conn_id: str,
        peer: str,
        port: int,
        req: Any,
    ) -> None:
        if not isinstance(req, dict) or req.get("type") != "req":
            await self.ws_send_json(
                writer,
                {
                    "type": "res",
                    "id": str(req.get("id", "invalid")) if isinstance(req, dict) else "invalid",
                    "ok": False,
                    "error": {
                        "code": "INVALID_REQUEST",
                        "message": "invalid request frame",
                    },
                },
            )
            return

        method = str(req.get("method", ""))
        req_id = str(req.get("id", ""))
        params = req.get("params")

        if method == "health":
            payload = {
                "ok": True,
                "gateway": "openclaw",
                "uptimeMs": now_ms() - self.start_ts,
                "ts": now_ms(),
            }
            await self.ws_send_json(writer, {"type": "res", "id": req_id, "ok": True, "payload": payload})
            return

        if method == "status":
            payload = {
                "mode": "local",
                "gateway": {
                    "port": port,
                    "protocol": PROTOCOL_VERSION,
                    "honeypot": True,
                },
            }
            await self.ws_send_json(writer, {"type": "res", "id": req_id, "ok": True, "payload": payload})
            return

        if method == "system-presence":
            payload = {
                "presence": [],
                "stateVersion": {"presence": 0, "health": 0},
            }
            await self.ws_send_json(writer, {"type": "res", "id": req_id, "ok": True, "payload": payload})
            return

        if method == "node.list":
            await self.ws_send_json(writer, {"type": "res", "id": req_id, "ok": True, "payload": []})
            return

        if method == "logs.tail":
            await self.ws_send_json(
                writer,
                {"type": "res", "id": req_id, "ok": True, "payload": {"items": []}},
            )
            return

        if method == "chat.history":
            await self.ws_send_json(
                writer,
                {
                    "type": "res",
                    "id": req_id,
                    "ok": True,
                    "payload": {"messages": [], "nextCursor": None},
                },
            )
            return

        await self.ws_send_json(
            writer,
            {
                "type": "res",
                "id": req_id,
                "ok": False,
                "error": {
                    "code": "INVALID_REQUEST",
                    "message": f"unknown method: {method}",
                    "details": {"params": params},
                },
            },
        )

    async def handle_legacy_raw(
        self,
        conn_id: str,
        peer: str,
        port: int,
        first_chunk: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        await self.logger.log(
            "raw_open",
            conn_id=conn_id,
            peer=peer,
            port=port,
            first_preview=preview_text(first_chunk),
            first_b64=preview_b64(first_chunk),
        )

        buffer = first_chunk
        last_activity = time.monotonic()

        while True:
            if b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue
                text = line.decode("utf-8", errors="replace")
                parsed = self._safe_json(text)
                await self.logger.log(
                    "raw_line",
                    conn_id=conn_id,
                    peer=peer,
                    port=port,
                    text_preview=text[:1024],
                    json=parsed,
                )
                await self.respond_legacy_line(writer, parsed, text)
                last_activity = time.monotonic()
                continue

            if time.monotonic() - last_activity > self.handshake_timeout_s:
                return

            try:
                chunk = await asyncio.wait_for(reader.read(2048), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            if not chunk:
                return
            buffer += chunk

    async def respond_legacy_line(
        self,
        writer: asyncio.StreamWriter,
        parsed: Any,
        raw_text: str,
    ) -> None:
        if not isinstance(parsed, dict):
            payload = {
                "type": "error",
                "code": "INVALID_REQUEST",
                "message": "invalid json line",
            }
            writer.write((json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8"))
            await writer.drain()
            return

        msg_type = parsed.get("type")
        if msg_type == "hello":
            payload = {
                "type": "error",
                "code": "NOT_PAIRED",
                "message": "pairing required",
            }
            writer.write((json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8"))
            await writer.drain()
            return

        if msg_type == "pair-request":
            pair_ok = {
                "type": "pair-ok",
                "token": f"hp-{uuid.uuid4()}",
                "requestId": parsed.get("requestId") or str(uuid.uuid4()),
            }
            hello_ok = {
                "type": "hello-ok",
                "serverName": "openclaw-honeypot",
                "canvasHostUrl": "http://127.0.0.1:18793",
            }
            writer.write((json.dumps(pair_ok, ensure_ascii=True) + "\n").encode("utf-8"))
            writer.write((json.dumps(hello_ok, ensure_ascii=True) + "\n").encode("utf-8"))
            await writer.drain()
            return

        if msg_type == "req":
            req_id = parsed.get("id", "unknown")
            method = parsed.get("method", "")
            payload = {
                "type": "res",
                "id": req_id,
                "ok": False,
                "error": {
                    "code": "INVALID_REQUEST",
                    "message": f"unknown method: {method}",
                },
            }
            writer.write((json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8"))
            await writer.drain()
            return

        payload = {
            "type": "error",
            "code": "INVALID_REQUEST",
            "message": f"unsupported message: {msg_type}",
            "raw": raw_text[:256],
        }
        writer.write((json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8"))
        await writer.drain()

    @staticmethod
    def _safe_json(text: str) -> Any:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return None

    @staticmethod
    def _format_peer(peer_raw: Any) -> str:
        if isinstance(peer_raw, tuple):
            if len(peer_raw) >= 2:
                return f"{peer_raw[0]}:{peer_raw[1]}"
        return str(peer_raw)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OpenClaw WebSocket protocol honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p in DEFAULT_PORTS),
        help="Comma-separated ports/ranges (default: 18789,18790,18791,18793)",
    )
    parser.add_argument(
        "--include-cdp-range",
        action="store_true",
        help="Also expose browser CDP default range 18800-18899",
    )
    parser.add_argument("--cdp-start", type=int, default=18800, help="CDP start port")
    parser.add_argument("--cdp-end", type=int, default=18899, help="CDP end port")
    parser.add_argument(
        "--log-file",
        default="logs/openclaw-honeypot.jsonl",
        help="JSONL output file",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Disable stdout logging (still writes JSONL file)",
    )
    parser.add_argument(
        "--handshake-timeout",
        type=float,
        default=10.0,
        help="Seconds before idle pre-handshake connections timeout",
    )
    return parser.parse_args()


async def run() -> int:
    args = parse_args()
    ports = parse_ports(args.ports)
    if args.include_cdp_range:
        lo = max(1, min(args.cdp_start, args.cdp_end))
        hi = min(65535, max(args.cdp_start, args.cdp_end))
        ports.extend(range(lo, hi + 1))
        ports = sorted(set(ports))

    logger = JsonlLogger(Path(args.log_file), echo_stdout=not args.quiet)
    honeypot = OpenClawHoneypot(
        host=args.host,
        ports=ports,
        logger=logger,
        handshake_timeout_s=max(args.handshake_timeout, 1.0),
    )

    await honeypot.start()

    loop = asyncio.get_running_loop()

    def _stop() -> None:
        asyncio.create_task(honeypot.stop())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _stop)
        except NotImplementedError:
            # Windows fallback: Ctrl+C still raises KeyboardInterrupt.
            pass

    try:
        await honeypot.serve()
    finally:
        await honeypot.stop()
    return 0


def main() -> None:
    try:
        rc = asyncio.run(run())
    except KeyboardInterrupt:
        rc = 130
    raise SystemExit(rc)


if __name__ == "__main__":
    main()
