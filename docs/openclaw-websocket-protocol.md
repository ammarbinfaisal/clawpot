# OpenClaw WebSocket Protocol Notes

This document summarizes the protocol behavior implemented in the cloned `openclaw` source tree.

## 1) Transport and entrypoints

OpenClaw's Gateway uses a single multiplexed server for HTTP + WebSocket traffic.

- Main Gateway port default: `18789` (`src/config/paths.ts`)
- WebSocket upgrade is accepted by the gateway upgrade handler (not path-restricted for gateway RPC)
- Canvas WS path (separate handler): `/__openclaw__/ws` (`src/canvas-host/a2ui.ts`)

Relevant files:
- `openclaw/src/gateway/server-runtime-state.ts`
- `openclaw/src/gateway/server-http.ts`
- `openclaw/src/canvas-host/a2ui.ts`

## 2) Default port family

OpenClaw derives additional service ports from `gateway.port`.

- `gateway.port` default: `18789`
- Legacy bridge default (historical): `18790`
- Browser control default: `18791`
- Canvas host default: `18793`
- Browser CDP default range: `18800-18899`

Source:
- `openclaw/src/config/paths.ts`
- `openclaw/src/config/port-defaults.ts`
- `openclaw/src/browser/profiles.ts`
- `openclaw/docs/gateway/bridge-protocol.md`

Note: current builds document the TCP bridge as legacy/deprecated; WS gateway is the primary control plane.

## 3) WS handshake flow

On socket open, server immediately emits challenge:

```json
{
  "type": "event",
  "event": "connect.challenge",
  "payload": { "nonce": "<uuid>", "ts": 1737264000000 }
}
```

First client frame must be a `req` for `connect`:

```json
{
  "type": "req",
  "id": "...",
  "method": "connect",
  "params": {
    "minProtocol": 3,
    "maxProtocol": 3,
    "client": {
      "id": "cli",
      "version": "x.y.z",
      "platform": "macos",
      "mode": "operator"
    },
    "role": "operator",
    "scopes": ["operator.read", "operator.write"],
    "auth": { "token": "..." },
    "device": {
      "id": "...",
      "publicKey": "...",
      "signature": "...",
      "signedAt": 1737264000000,
      "nonce": "<challenge nonce>"
    }
  }
}
```

On success, server responds with `res(ok=true)` containing `hello-ok` payload:

- `protocol` (currently `3`)
- `server` metadata including `connId`
- `features.methods` and `features.events`
- `snapshot` (presence/health/stateVersion/uptime)
- `policy` (`maxPayload`, `maxBufferedBytes`, `tickIntervalMs`)
- optional `auth.deviceToken` (issued for paired device identity)

Core references:
- `openclaw/src/gateway/server/ws-connection.ts`
- `openclaw/src/gateway/server/ws-connection/message-handler.ts`
- `openclaw/src/gateway/protocol/schema/frames.ts`
- `openclaw/src/gateway/protocol/schema/protocol-schemas.ts`

## 4) Frame model

Top-level frame union (`type` discriminator):

- Request: `{"type":"req","id","method","params"}`
- Response: `{"type":"res","id","ok","payload"|"error"}`
- Event: `{"type":"event","event","payload","seq?","stateVersion?"}`

After handshake, only `req` frames are accepted from the client.

Reference:
- `openclaw/src/gateway/protocol/schema/frames.ts`
- `openclaw/src/gateway/server/ws-connection/message-handler.ts`

## 5) Auth, device identity, and pairing behavior

Handshake checks include:

- Protocol negotiation vs `PROTOCOL_VERSION=3`
- Role validation (`operator` or `node`)
- Origin check for Control UI / webchat clients
- Token/password/tailscale auth resolution
- Device identity verification (id/public key/signature/signedAt/nonce)
- Pairing gate (new or upgraded role/scope can require approval)

Common handshake failures return `res(ok=false)` and close with code `1008`.

Reference:
- `openclaw/src/gateway/auth.ts`
- `openclaw/src/gateway/server/ws-connection/message-handler.ts`

## 6) Known error codes

Protocol error codes currently defined:

- `NOT_LINKED`
- `NOT_PAIRED`
- `AGENT_TIMEOUT`
- `INVALID_REQUEST`
- `UNAVAILABLE`

Reference:
- `openclaw/src/gateway/protocol/schema/error-codes.ts`

## 7) Advertised methods and events

Canonical method/event lists are produced in:

- `openclaw/src/gateway/server-methods-list.ts`

Notable events include:
- `connect.challenge`
- `agent`
- `chat`
- `presence`
- `tick`
- `shutdown`
- `health`
- `node.invoke.request`
- `device.pair.requested`
- `exec.approval.requested`

The method surface includes status/config/chat/agent/node/device/pairing/cron/tooling operations over the same WS channel.

## 8) Operational constants

From gateway constants:

- max payload: `512 KiB`
- max buffered bytes: `1.5 MiB`
- handshake timeout: `10s`
- tick interval: `30s`

Reference:
- `openclaw/src/gateway/server-constants.ts`

## 9) Legacy bridge context

OpenClaw still documents a historical bridge protocol (TCP JSONL, old default `18790`) but marks it as legacy in docs; modern node transport is the gateway WebSocket protocol.

Reference:
- `openclaw/docs/gateway/bridge-protocol.md`
