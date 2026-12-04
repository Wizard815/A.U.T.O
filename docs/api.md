# API

## Agents (Bearer agent token, JSON, gzip allowed)

| Route | |
|---|---|
| `POST /api/agent/join` | `{code, name, os, model, serial, live}` → `{id, name, token}`. No token; 10 tries per address per 10 min |
| `POST /api/agent/report` | one report → `{next_s, jobs, bench}` |
| `POST /api/agent/spool` | reports kept while offline |
| `POST /api/agent/jobs?wait=25` | long poll for jobs |
| `POST /api/agent/result` | a job's result |

## Wizard (session cookie; changes need the `X-Auto: 1` header)

`POST /api/login`, `POST /api/logout`, `GET /api/overview`, `GET|PUT /api/model-calls {on}`, `GET|PUT|DELETE /api/machines/{id}`, `POST /api/machines/{id}/run {action, target}`, `POST /api/proposals/{id}/yes|no`, `GET /api/incidents/{id}`, `POST /api/incidents/{id}/say {text}`, `POST /api/incidents/{id}/close`, `POST /api/codes {kind: once|stick, label}`, `DELETE /api/codes/{id}`, `POST /api/offline {text}`.

## Read token (`AUTO_READ_TOKEN`)

`GET /api/glance`, `GET /metrics`.

## Hermes Studio (`AUTO_MCP_TOKEN`)

`POST /mcp`: MCP over HTTP (JSON-RPC 2.0, one request per call, JSON replies). Methods `initialize`, `ping`, `tools/list`, `tools/call`; notifications get 202. Tools in [integrations.md](integrations.md#hermes-studio).

## Run gateway (`AUTO_GATEWAY_KEY_<CALLER>`)

`GET /v1/ops`, `POST /v1/runs`, `GET /v1/runs`, `GET /v1/runs/{id}`, `GET /v1/runs/{id}/events` (SSE), `POST /v1/runs/{id}/stop`, `POST /v1/runs/{id}/approval`. Ops `fleet`, `problems`, `machine`, `history`, `look`, `fix`; a `fix` is a proposal that waits for Wizard's Yes. The contract, shared with T.I.T.A.N and Overseer, is in [gateway.md](gateway.md).

## Open

`GET /`, `GET /health`, `GET /install.sh`, `GET /install.ps1`, `GET /download/auto-agent-{os}-{arch}[.exe]`.
