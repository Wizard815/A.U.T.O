# A.U.T.O agent guide

A.U.T.O (Autonomous Upkeep & Troubleshooting Officer) is Wizard's own multi-machine system auditor: a hub (`cmd/auto`) and an agent per machine (`cmd/auto-agent`), plus a USB live stick. Go 1.24, one module, no build step for the page (`internal/hub/page.html` is embedded).

| Path | What |
|---|---|
| `cmd/auto` | hub: config from `AUTO_*`, `serve`, `passwd`, `code` |
| `cmd/auto-agent` | agent: `join`, `run [--console]`, `once`, `qr`, `check`, `sophos-pin` |
| `internal/report` | wire types shared by both |
| `internal/rules` | findings from a snapshot (the free layer) |
| `internal/probe`, `internal/bench` | the snapshot and benchmark (Linux, Windows, macOS) |
| `internal/agentd` | agent loop, spool, its own fix list (`actions.go`), plugins (`plugins.go`) |
| `internal/offline` | the no-network QR code |
| `internal/hub/map.go`, `map.html`, `maplinks.json` | the map and its look-only embed ([docs/map.md](docs/map.md)) |
| `internal/hub` | reports, deciding (`decide.go`), jobs, page, Overseer push, Hermes Studio MCP (`mcp.go`), the read-only home screen `/screen` (`screen.go`: machines joined with Argos's overview and Workshop) |
| `internal/gateway` | the run gateway ([docs/gateway.md](docs/gateway.md)), identical in T.I.T.A.N and Overseer; A.U.T.O's ops are `internal/hub/gateway.go` |
| `internal/sophos` | Sophos firewall watch: read-only XML API, SNMP, syslog parser and log findings, the fake firewall ([docs/sophos.md](docs/sophos.md)); the hub's listener is `internal/hub/syslog.go` |
| `internal/hub/brain` | decision model + chat model (via Argos) |
| `internal/fakes` | fake Argos and Overseer for tests and `demo/` |
| `sparekey/` | Spare Key: a separate Android app that sets a new PIN on a locked device ([docs/spare-key.md](docs/spare-key.md)); `cd sparekey && ./gradlew testDebugUnitTest lintDebug`, then `scripts/e2e.sh` on an emulator |
| `live/`, `scripts/build-live.sh` | the USB stick image |

## Rules

- **Only Wizard.** One account (`AUTO_OWNER`); no roles, no other logins.
- **The agent's list is the wall.** A fix runs only if `agent.yaml` lists it (and its target); the hub checks too. A new fix means a new named action in `internal/agentd/actions.go`, never a shell.
- **Fixes need Wizard's Yes**, except actions Wizard ticked as auto-fix for that machine (never `reboot`).
- **Stick machines only look.** Stick keys join look-only; the hub drops changing actions they offer.
- **Models decide only within code checks**: unlisted fixes, low confidence, and waving off a critical problem all become escalate.
- **Agents dial out only**; nothing listens on a machine.
- **Docker through the socket proxy** on Unraid, never the raw socket in the agent.
- **Hermes (MCP) reads, looks and proposes**; its proposals wait for Wizard's Yes like any other. Plugins live only on the machine and are refused when others can write them.
- **The run gateway adds no powers.** Its `fix` op is a proposal that waits for Wizard's Yes; only a key with the `approve` scope (T.I.T.A.N's owner-only A.U.T.O section) may answer it, and the answer goes through `Answer` like the page's button. Keep `internal/gateway` identical across the three apps.
- **Firewalls are look-only.** `internal/sophos` sends only `<Get>` for the tags in `readTags`; no fix ever targets a firewall. Syslog is taken only from `AUTO_SYSLOG_FROM`, and user names leave for Overseer as pseudonyms.
- **Overseer is push only.** Never make Overseer call the hub.
- **Spare Key stays apart from the hub and agent.** The protected device never stores the reset token or the phrase, the relay sees only sealed text, a command runs once, and it does nothing but set a PIN. The debug-only `TestSetup` never goes in a release build.
- Secrets in env vars only. Dependencies pinned, at least two weeks old.
- New behaviour gets a test (`go test ./...`), security rules especially. Test names: `TestHub_*`, `TestRunner_*`, `TestAgent_*`, `TestRules_*`, `TestProbe_*`, `TestOffline_*`, `TestConfig_*`, `TestGateway_*`, `TestSophos_*`.
- Run `gofmt -w .` before committing.

Where the work stands and what is next (2026-12-24): [HANDOFF.md](HANDOFF.md).
