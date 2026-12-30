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

**Unraid** (its own agent): put the `agent.yaml` from the Add page in `/mnt/user/appdata/auto-agent/`. The hub container runs it for you (`AUTO_LOCAL_AGENT` in `docker-compose.yml`) and starts it within 30 seconds; no separate agent container. It reads the host through `/host` (read only), and keeps its identity and spool in that folder. See [Unraid](#unraid) below.

**Mac**: the installer makes a LaunchDaemon (`/Library/LaunchDaemons/local.auto-agent.plist`, log in `/var/log/auto-agent.log`). Disk checks skip read-only images and network shares.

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
  update_packages: true     # apt, dnf or pacman; never automatic
  reboot: false
plugins: {dir: /etc/auto-agent/plugins.d, every: 5m, timeout: 30s}   # see plugins.md
```

`auto-agent check` says what's wrong with the file and lists what it allows. `auto-agent once` prints one look, with what the rules make of it.

The looks (`recheck`, `run_benchmark`, `collect_logs`) are always on. They read logs only for listed or currently failing services and containers. A changing action can't run twice within 10 minutes on the same target.

## Unraid

On Unraid the agent runs inside the hub's container, as its own process: the hub starts it, starts it again if it stops, and stops it with the container. It still talks to the hub over HTTP and runs only what its `agent.yaml` lists. The hub and agent run as the user `auto` (uid 10001); the container starts as root only to run the Docker gate and to hand `/data` and `/agent` to `auto`. Run commands as that user too: `docker exec -u auto auto /auto passwd`. Moving from the old layout (separate `auto-agent` and `auto-docker-proxy` containers): remove both; the old agent kept its identity inside itself, so make a new join code once.

The agent sees Unraid in three ways, none of them a plugin or a privileged container:

- **The array.** It reads Unraid's own state files (`/var/local/emhttp/var.ini` and `disks.ini`) through `/host`: whether the array is started, a parity check and how far it is, errors from the last check, and each disk's status, temperature and read/write errors. A disabled or missing disk is critical and tagged backup-now. Drive temperatures warn at 50 °C and are critical at 55 °C (`limits: {drive_temp_warn, drive_temp_crit}`); cache pools use the general limit, since they're usually NVMe.
- **Docker, through a gate.** The socket is mounted into A.U.T.O's container, but only the Docker gate (`auto dockergate`, `internal/dockergate`, running as root) opens it. It lets through listing containers, reading their logs and restarting them, nothing else: no new containers, no exec, no deleting, no images. The agent reaches it at `tcp://127.0.0.1:2375`; as the user `auto` it can't open the socket itself. It still restarts only the containers listed in `agent.yaml`. `prune_images` isn't allowed through the gate. If the host socket is open to every user, the gate warns in the log.
- **Plugins** for anything else, like the MI50s: see [plugins.md](plugins.md).

The Unraid Management Agent plugin (which Hermes Studio already uses) isn't needed. A native Unraid `.plg` for the agent could come later, but the container already sees everything above.

## Debian, Ubuntu, Fedora, Arch

On a normal Linux install the agent also reports, without any setup:

- **Updates**, counted every 6 hours from the local package lists (`apt-get -s upgrade`, `dnf --cacheonly check-update` and `updateinfo`, or Arch's `checkupdates`). Security updates are a warning with `update_packages` as the fix; others are just noted.
- **A reboot needed** (`/var/run/reboot-required`, or on Arch the running kernel's modules gone after an upgrade).
- **The journal**: errors in the last hour (warning at 100, `limits: {journal_errors}`) and memory kills by the kernel, with a few recent error lines (scrubbed) for the models to read.
- **Failed systemd units**, as before.

`update_packages` runs `apt-get update` then `unattended-upgrade` (or `apt-get upgrade -y`), `dnf upgrade --security -y`, or `pacman -Syu --noconfirm`, for up to 45 minutes. It always needs Wizard's Yes and can't be ticked for auto-fix. On Arch, a full upgrade can need care, so leave it off the list there if you'd rather update by hand.

## When the hub can't be reached

Reports go into a spool under the state folder: `/var/lib/auto-agent/spool`, or `C:\ProgramData\auto-agent\spool` on Windows. The spool holds up to 10,000 reports, about a week. Once the hub answers again, they go up 50 at a time with their own times. The hub keeps their numbers and passes them on to Overseer. Only the live report decides what's open now.
