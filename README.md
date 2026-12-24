# A.U.T.O

[![License: PolyForm Shield 1.0.0](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-blue)](LICENSE)

**Autonomous Upkeep & Troubleshooting Officer**: Wizard's own system auditor. It watches every machine Wizard owns (Unraid, the Hermes box, the Windows PC, a Pi), checks health and performance, and fixes what it can after Wizard says Yes. It's named after the autopilot in WALL-E.

It's like T.I.T.A.N, but for Wizard alone. Nobody else has a login. And it's not tied to one server: an agent runs on each machine and dials home. It can even boot a PC from a USB stick to check it.

![The board: every machine with its numbers and problems](docs/images/board.png)

## How it decides (the 95/5 split)

Most problems never reach a big model. Each layer only passes on what it can't settle:

1. **Rules** (plain code, free). Examples: a disk over 90% full, inodes running out, memory and swap both high, the CPU overloaded for 3 rounds, too hot, a failing or worn drive (SMART), a failed service, an unhealthy container, an Unraid disk disabled or hot, security updates or a reboot waiting, errors piling up in the journal, a problem a plugin reports, an address it can't reach, the benchmark much slower than usual, a machine that stopped reporting.
2. **Memory**. When the same problem on the same machine was decided this week, that decision is reused. If a fix keeps failing to make it go away, it goes up a level.
3. **The decision model** (`auto-decide` in Argos: small and fast). It looks only at *new* problems and answers `ok`, `watch`, `fix` (one fix from that machine's list), or `escalate`. The code holds it to that. A fix that isn't on the list, low confidence, or a critical problem waved away all become `escalate`.
4. **The chat model** (`auto-chat`, with `auto-fallback`). It only runs on `escalate`. It reads the machine's numbers and history, reads logs on the machine, can run a benchmark, searches Overseer for past incidents, and then explains what's wrong and offers a fix.

The board shows what share each layer settled, so you can see whether 95% holds.

![A failed service: the chat model read the logs and offers a restart](docs/images/incident.png)

## How it stays safe

- **Every fix waits for Wizard's Yes.** The one exception: on a machine's page, you can tick a fix to run without asking when the decision model picks it (a reboot can never be ticked).
- **Each agent has its own list.** `agent.yaml` on the machine says which fixes exist and on what: `clean_temp` (files older than 7 days in the folders you list), `vacuum_journal`, `restart_service` and `restart_container` (named ones only), `prune_images` (dangling only), `update_packages`, and `reboot`. The hub can ask, but it can't add anything. Like titan-hands, a fooled hub still can't make an agent do anything else.
- **No shell.** Each action is a fixed command or Docker API call, with the target as a single argument.
- **Agents only dial out.** They listen on nothing, so they work behind any router or phone hotspot.
- **The USB stick only looks.** A stick key joins machines look-only, and the hub drops any fix they offer.
- **Docker goes through a proxy** on Unraid: list, logs and restart only. Hermes Studio can read and propose, never run a fix.
- **Logs are scrubbed** of keys, tokens, passwords and emails before a model sees them.

## Parts

| | |
|---|---|
| `auto` (hub) | container on Unraid, `:8140`. Wizard's page, the models, the event feed, pushes to Overseer |
| `auto-agent` | one static program for Linux, Windows and macOS (amd64/arm64). The hub hands out builds at `/download/` |
| USB stick | Alpine Linux with the agent built in. See [docs/live-stick.md](docs/live-stick.md) |

## Set it up on Unraid

1. `mkdir -p /mnt/user/appdata/auto/data /mnt/user/appdata/auto-agent`. Copy `.env.example` to `.env` and fill it in (`AUTO_FIRST_PASSWORD`, `AUTO_LAN_URL`, `AUTO_PUBLIC_URL`, `AUTO_ARGOS_URL`, the Overseer token, `AUTO_READ_TOKEN`).
2. In Argos, make the model names `auto-decide`, `auto-chat` and `auto-fallback` (see [docs/models.md](docs/models.md)).
3. `docker compose up -d --build auto`, then open `http://<unraid>:8140` and sign in as `wizard`.
4. Add machines from **Add a machine**. It gives you a one-time code and a one-line install for Linux or Mac (`curl … | sudo sh`) and for Windows (PowerShell), plus an `agent.yaml` for the Unraid box's own agent: drop it in `/mnt/user/appdata/auto-agent/` and the hub container runs it. See [docs/agents.md](docs/agents.md).

![Add a machine: the code and the install lines](docs/images/add.png)

## Try it without touching anything

```sh
go run ./demo    # fake Argos and Overseer, five pretend machines
```

Open http://127.0.0.1:9940 and sign in as `wizard` with the password `password-wizard`.

## More

- [docs/agents.md](docs/agents.md): installing agents, `agent.yaml`, Unraid, Debian/Ubuntu/Arch, Windows
- [docs/plugins.md](docs/plugins.md): your own checks (GPU, ZFS, UPS examples)
- [docs/sophos.md](docs/sophos.md): watching a Sophos firewall (read-only API, SNMP, syslog)
- [docs/live-stick.md](docs/live-stick.md): the USB stick, wired and phone networking, no-network QR codes
- [docs/spare-key.md](docs/spare-key.md): Spare Key, a separate Android app that sets a new PIN on a locked device
- [docs/models.md](docs/models.md): choosing the decision and chat models in Argos
- [docs/integrations.md](docs/integrations.md): Overseer (numbers, decisions, timeline), Hermes Studio (MCP), DASH, Grafana, ntfy
- [docs/gateway.md](docs/gateway.md): the run gateway (start, follow, stop runs with a key); T.I.T.A.N's A.U.T.O section uses it
- [docs/api.md](docs/api.md): every route

`go test ./...` runs the tests against fakes.

## License

A.U.T.O is source-available under the
[PolyForm Shield License 1.0.0](LICENSE). You can read, run, change and share
it for free, including at work. You can't sell it or offer it as a competing
product or hosted service without permission: open an issue titled
"License request" to ask. [docs/LICENSING.md](docs/LICENSING.md) explains it
in plain English.
