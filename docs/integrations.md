# Overseer, Hermes Studio, DASH, Grafana, ntfy

## Overseer

A.U.T.O pushes and Overseer never calls it, so a USB boot or a machine that was offline simply catches up later with its own times. Set `AUTO_OVERSEER_URL` and an ingest token in `AUTO_OVERSEER_TOKEN`.

Every 30 seconds the hub sends whatever is new:

- **Numbers** go to `POST /api/ingest?name=auto` as kind `metrics`, one record per machine per report: `auto_cpu_percent`, `auto_mem_percent`, `auto_swap_percent`, `auto_load5`, `auto_disk_max_percent`, `auto_temp_max_c`, and with a benchmark also `auto_bench_*`, each labelled `machine`. Machines that have them also send `auto_unraid_disk_temp_c{disk}`, `auto_unraid_disk_errors{disk}`, `auto_unraid_parity_pct`, `auto_linux_updates`, `auto_linux_security_updates`, `auto_linux_journal_errors_1h`, `auto_linux_oom_kills_1h`, and plugin numbers as `auto_plugin_<name>{plugin}`. Overseer keeps them in its telemetry (rolled up hourly, kept for years), and its Grafana sees them.
- **Events** go to the same route as readable text, which Overseer embeds and makes searchable. The kinds are `decision` (problem, layer, model, verdict, reason), `diagnosis` (the chat model's answer), `fix` (what ran, by whom, the result), `incident`, `joined`, `offline`, `cleared`, `offline-report` and `notice`.
- **Timeline**: applied fixes and real incidents go to `POST /api/timeline` (kinds `fix` and `incident`), so they line up with model releases. Routine checks never go there.

The hub keeps its own numbers for `AUTO_SAMPLE_DAYS` (90). Anything Overseer hasn't taken yet is kept 30 days longer.

With `AUTO_OVERSEER_READ_TOKEN` set, the chat model can search Overseer (`source=import:auto`) for earlier incidents like the one in front of it.

## Hermes Studio

The hub has an MCP endpoint, so Studio adds it like the Unraid one. Set `AUTO_MCP_TOKEN` on the hub, then in Studio's **MCP** page press **Add** with:

- URL: `http://192.168.20.5:8140/mcp` (the hub's LAN address)
- Bearer token: the value of `AUTO_MCP_TOKEN`

Hermes then has six tools:

| Tool | |
|---|---|
| `auto_fleet` | every machine: up or down, CPU, memory, fullest disk, hottest sensor, open problems |
| `auto_machine` | one machine in detail |
| `auto_problems` | open problems, worst first, with what A.U.T.O decided, and fixes waiting |
| `auto_history` | a machine's problems and jobs over 30 days |
| `auto_look` | run a look (`recheck`, `collect_logs`, `run_benchmark`) and wait for the answer |
| `auto_propose_fix` | offer Wizard a fix from the machine's own list |

Hermes can't run a fix. `auto_propose_fix` makes a proposal marked "Hermes Studio" that waits for Wizard's Yes on A.U.T.O's page, like the chat model's. It can't be ticked for auto-fix either. The MCP token is separate from the read token, so DASH's token can't run looks.

## DASH

`GET /api/glance` with `Authorization: Bearer $AUTO_READ_TOKEN` returns a small feed for DASH's screen and its phone app:

```json
{"at": 1795000000, "machines": 5, "up": 4, "down": ["pi-dash-gw"],
 "worst": {"machine": "unraid", "severity": "warn", "summary": "/mnt/cache is 93% full"},
 "fixes_waiting": 2, "incidents_open": 1, "without_chat_pct": 96,
 "list": [{"n": "unraid", "s": "up", "w": "warn", "c": 38, "m": 48, "d": 93}]}
```

It's read only. Saying Yes to fixes stays on the hub's page, which works on a phone. A DASH mod can link to it.

## Grafana or Prometheus

`GET /metrics` (same read token) gives `auto_machine_up`, `auto_cpu_percent`, `auto_mem_percent`, `auto_disk_max_percent`, `auto_temp_max_c`, `auto_problems_open` per machine, `auto_decisions_30d{layer}`, and the Unraid, distro and plugin numbers listed under Overseer. Overseer already has the history, so this is only needed for a live panel.

## ntfy

Set `AUTO_NTFY_URL` (a topic URL) to get phone notices when:

- a fix is waiting for your Yes,
- a problem goes to the chat model,
- a problem is critical,
- a fix fails,
- a machine stops reporting or comes back,
- a new machine joins.
