# Agents

An agent runs on each machine. It takes a look every minute (CPU, memory, disks, temperatures, drive health, failed services, containers, network) and sends it to the hub. It also runs a short benchmark once a day. It runs only the jobs the hub sends that are on its own list.

## Install

On the hub's **Add a machine** page, press **Make a join code**. A code joins one machine and expires in a day.

**Linux or Mac** (as root):

```sh
curl -fsSL http://192.168.20.5:8140/install.sh | sudo sh -s -- XXXXX-XXXXX-XXXXX-XXXXX
```

This puts the agent in `/usr/local/bin`, writes `/etc/auto-agent/agent.yaml` (it turns on `docker:` if it finds the socket), joins, and starts the `auto-agent` systemd service.

**Windows** (PowerShell as administrator):

```powershell
& ([scriptblock]::Create((irm http://192.168.20.5:8140/install.ps1))) XXXXX-XXXXX-XXXXX-XXXXX
```

This puts the agent in `C:\ProgramData\auto-agent` and runs it as SYSTEM, from a scheduled task that starts at boot.

**Unraid** (its own agent): put the `agent.yaml` from the Add page in `/mnt/user/appdata/auto-agent/`, then run `docker compose up -d auto-agent`. The container reads the host through `/host` (read only). It needs the Docker socket for container states, logs and restarts. For drive health, uncomment `privileged: true`. Unraid already watches SMART itself, so this is optional.

**Mac**: there's no launchd file yet. Run `sudo auto-agent run --config /etc/auto-agent/agent.yaml` from a LaunchDaemon of your own.

## agent.yaml

```yaml
hubs:                       # tried in order; the one that answered last goes first
  - http://192.168.20.5:8140
  - https://auto.example.net
every: 60s                  # the hub may ask for a different pace
bench_every: 24h
docker: /var/run/docker.sock
smart: true                 # uses smartctl when it's installed
reach: [192.168.20.1:53, https://argos.local]   # TCP host:port or http(s) URL
watch_services: [hermes-agent]                  # needed on Windows; Linux reads systemd's failed list anyway
limits: {disk_warn: 90, temp_warn: 85, ignore: ["disk:/mnt/backup"]}
actions:                    # the only fixes this machine will run
  clean_temp: [/tmp, /var/tmp]
  clean_days: 7
  vacuum_journal: true
  restart_service: [hermes-agent]
  restart_container: [faith, argos]
  prune_images: true
  reboot: false
```

`auto-agent check` says what's wrong with the file and lists what it allows. `auto-agent once` prints one look, with what the rules make of it.

The looks (`recheck`, `run_benchmark`, `collect_logs`) are always on. They read logs only for listed or currently failing services and containers. A changing action can't run twice within 10 minutes on the same target.

## When the hub can't be reached

Reports go into a spool under the state folder: `/var/lib/auto-agent/spool`, or `C:\ProgramData\auto-agent\spool` on Windows. The spool holds up to 10,000 reports, about a week. Once the hub answers again, they go up 50 at a time with their own times. The hub keeps their numbers and passes them on to Overseer. Only the live report decides what's open now.
