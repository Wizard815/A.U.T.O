# Overseer, DASH, Grafana, ntfy

## Overseer

A.U.T.O pushes and Overseer never calls it, so a USB boot or a machine that was offline simply catches up later with its own times. Set `AUTO_OVERSEER_URL` and an ingest token in `AUTO_OVERSEER_TOKEN`.

Every 30 seconds the hub sends whatever is new:

- **Numbers** go to `POST /api/ingest?name=auto` as kind `metrics`, one record per machine per report: `auto_cpu_percent`, `auto_mem_percent`, `auto_swap_percent`, `auto_load5`, `auto_disk_max_percent`, `auto_temp_max_c`, and with a benchmark also `auto_bench_*`, each labelled `machine`. Overseer keeps them in its telemetry (rolled up hourly, kept for years), and its Grafana sees them.
- **Events** go to the same route as readable text, which Overseer embeds and makes searchable. The kinds are `decision` (problem, layer, model, verdict, reason), `diagnosis` (the chat model's answer), `fix` (what ran, by whom, the result), `incident`, `joined`, `offline`, `cleared`, `offline-report` and `notice`.
- **Timeline**: applied fixes and real incidents go to `POST /api/timeline` (kinds `fix` and `incident`), so they line up with model releases. Routine checks never go there.

The hub keeps its own numbers for `AUTO_SAMPLE_DAYS` (90). Anything Overseer hasn't taken yet is kept 30 days longer.

With `AUTO_OVERSEER_READ_TOKEN` set, the chat model can search Overseer (`source=import:auto`) for earlier incidents like the one in front of it.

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

`GET /metrics` (same read token) gives `auto_machine_up`, `auto_cpu_percent`, `auto_mem_percent`, `auto_disk_max_percent`, `auto_temp_max_c`, `auto_problems_open` per machine, and `auto_decisions_30d{layer}`. Overseer already has the history, so this is only needed for a live panel.

## ntfy

Set `AUTO_NTFY_URL` (a topic URL) to get phone notices when:

- a fix is waiting for your Yes,
- a problem goes to the chat model,
- a problem is critical,
- a fix fails,
- a machine stops reporting or comes back,
- a new machine joins.
