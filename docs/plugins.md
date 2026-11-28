# Plugins

A plugin is any program in the agent's plugins folder. Use one to teach A.U.T.O about something it doesn't check itself: a GPU, a ZFS pool, a UPS, an app's own health page.

| Where | Folder |
|---|---|
| Linux, Mac | `/etc/auto-agent/plugins.d/` |
| Unraid agent container | `/mnt/user/appdata/auto-agent/plugins.d/`, with `plugins: {dir: /config/plugins.d}` in its `agent.yaml`. Appdata is usually open to everyone, so `chown root:root` and `chmod 755` this folder |
| Windows | `C:\ProgramData\auto-agent\plugins.d\` (`.ps1` files run through PowerShell) |

The agent runs each one every 5 minutes (`plugins: {every: 5m, timeout: 30s}` in `agent.yaml`) and reads what it prints:

```json
{"metrics": {"gpu0_junction_c": 71, "gpu0_busy_pct": 40},
 "problems": [{"key": "gpu0-hot", "severity": "warn", "summary": "gpu0 is hot (junction 97 °C)",
               "evidence": "warning at 95 °C", "sustain": 3, "fixes": [{"action": "restart_container", "target": "llama"}]}]}
```

- **metrics** become `auto_plugin_<name>{plugin, machine}` in Overseer, Grafana and `/metrics`. Up to 50, names of letters, digits, `_`, `.` and `-`.
- **problems** go through the same layers as any other finding: memory, the decision model, then the chat model. `severity` is `info`, `warn` or `crit`. `sustain` (1 to 10) is how many rounds in a row it has to show up first. `fixes` can only name actions that are already on the machine's list. Up to 20.
- A plugin that fails, prints something else or runs too long shows up as an `info` problem ("plugin ups didn't answer"), with its error.

## What keeps it safe

- Plugins exist only on the machine. The hub can't add, change or start one.
- The agent refuses a plugin, or the whole folder, that another user could change: it must not be a link, must not be group or world writable, and must belong to root (or the agent's own user). `chmod 755` and `chown root` fix it.
- A plugin gets a bare environment: `PATH`, `LANG=C`, `AUTO_PLUGIN` (its name) and, in a container, `HOST_ROOT`, `HOST_PROC` and `HOST_SYS`. Settings go at the top of the script.
- Its output is cut at 64 KB and scrubbed of keys, tokens and passwords before it leaves the machine.

## Examples

In [`examples/plugins/`](../examples/plugins). Copy one in and `chmod 755` it.

| | |
|---|---|
| `amdgpu` | AMD GPUs (the MI50s) from sysfs: temperature, junction, busy, VRAM. No `rocm-smi`, so it works in the Unraid container |
| `zfs` | ZFS pools: used, fragmentation, not ONLINE, too full (needs `zpool`) |
| `ups` | a UPS through NUT `upsc`: charge, load, runtime, on battery, low battery |
| `windows-update.ps1` | Windows: pending updates and a pending reboot |

`auto-agent once` prints the plugins' answers with the rest of a look, so you can test one before the hub sees it.
