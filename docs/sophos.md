# Sophos firewall

A.U.T.O can watch a Sophos Firewall (SFOS): the free Home edition or a
business licence, on its own PC or in a VM, as the main router or behind
another one. It reads the firewall three ways and **never changes it**:

| Way | Who | What it gives |
|---|---|---|
| XML API | an agent, every 5 minutes | is the firewall answering, which ports are in the WAN zone and turned on, is a config backup scheduled |
| SNMP | the same agent | real link state of every port, memory, disk, swap, CPU temperature, every firewall service, subscriptions and when they end, IPsec tunnels |
| Syslog | the hub, all the time | gateway up/down, IPS and ATP hits, malware, failed and new admin sign-ins, IPsec tunnels dropping, health errors, and counts of everything |

Use any of them alone. API plus SNMP plus syslog sees the most.

The firewall shows up on the machine whose agent watches it, as plugin
`sophos-<name>`. Its problems take the normal path: rules, then the decision
model, then the chat model. There are no firewall fixes, so the models can
only explain and escalate. The firewall is the house's router: a wrong
change cuts everyone off, A.U.T.O included.

![The overview with a firewall that lost its internet link](images/firewall.png)

## Example: Wizard's setup

FellasWall: Sophos SFVH, SFOS 21.5.1, on its own i7-3770 PC. It's the main
router: WAN on Port10, the main LAN on Port2 (192.168.20.0/24). The Unraid
box's own agent (the one in the hub container) watches it, and the hub takes
its syslog.

## 1. On the firewall

**A read-only API user.** Web admin > Profiles > Device access: add a
profile, say `auto-read`, with every area set to **Read-only** (or None).
Authentication > Users: add a user `auto-reader` of type Administrator with
that profile, and a long password. No MFA on this user: a script can't type
a code.

**API access.** Administration > API access (Backup & firmware > API on
SFOS 19 to 21): turn it on, and under Allowed IP hosts add only the machine
whose agent will watch (for Wizard, the Unraid box). Don't add Any or a whole
network.

**SNMP** (optional, but it's the only way to see real link state and
services). Administration > SNMP: turn on the agent. Prefer SNMPv3 with SHA256
and AES; v2c works if that's all you have. Then Administration > Device access:
tick SNMP for the zone the watcher is in (LAN for Wizard).

**Syslog** (optional). System services > Log settings: add a syslog server
with the hub's address and port 5140, UDP or TCP, facility any, severity
Information. Tick what to send. Firewall, IPS, ATP, Anti-Virus, Events and
System Health are the useful ones. "Allowed" traffic is counted but never
stored line by line, so ticking it only costs network.

## 2. The agent (`agent.yaml`)

Get the firewall's certificate fingerprint (it's self-signed, so the agent
pins it instead):

```sh
auto-agent sophos-pin 192.168.20.1:4444
# in the hub container:  docker exec auto /auto-agent sophos-pin 192.168.20.1:4444
```

Check it against the certificate the web console shows, then add:

```yaml
sophos:
  - name: fellaswall                    # lower-case; the same name goes in AUTO_SYSLOG_FROM
    url: https://192.168.20.1:4444      # the web admin port
    user: auto-reader
    password_env: AUTO_SOPHOS_PASSWORD  # the NAME of an env var, never the password
    tls_sha256: 4f:1c:...               # from sophos-pin (or ca_file: /path/ca.pem)
    snmp:
      host: 192.168.20.1
      version: "3"
      user: auto
      auth: SHA256                      # SHA, SHA256, SHA512, MD5
      auth_env: AUTO_SOPHOS_SNMP_AUTH
      priv: AES                         # AES, AES256, DES, none
      priv_env: AUTO_SOPHOS_SNMP_PRIV
      # v2c instead:  version: "2c", community_env: AUTO_SOPHOS_SNMP_COMMUNITY
    # wan: [Port10]                     # default: the ports the API puts in the WAN zone
    # services: [network, database, garner, dns, ips]   # must be running (the default)
    # every: 5m
    # limits: {mem_pct: 90, disk_pct: 85, swap_pct: 60, temp_c: 85, licence_day: 30}
```

Put the passwords in the agent's environment. For the Unraid box's own agent
that's the hub's `.env` (the hub passes it on). Other firewalls are more
list entries with other names. Logs only: just `- name: fellaswall`.

`auto-agent check` checks the config; `auto-agent once` prints what the
firewall says before the hub sees it.

## 3. The hub (`.env`)

```sh
AUTO_SYSLOG_ADDR=:5140
AUTO_SYSLOG_FROM=fellaswall=192.168.20.1     # name=address, comma separated
```

and publish the port in `docker-compose.yml` (`5140:5140/udp`, `5140:5140/tcp`).
Lines from any address not listed are dropped. If the firewall sends through
NAT, list the address the hub actually sees.

## What it raises

| Problem | From | Level |
|---|---|---|
| Firewall not answering on API or SNMP | agent | crit |
| Only one of API or SNMP answering | agent | warn |
| Internet port has no link (SNMP), or is off (API only) | agent | crit |
| Gateway went down | syslog | crit, until a "gateway up" line |
| A service is dead or frozen, or one of `services:` isn't running | agent | crit |
| ATP or malware hit from a device | syslog | crit, for an hour |
| A home device set off the IPS | syslog | warn, for 15 minutes |
| Failed sign-ins from one address (5 in 15 minutes) | syslog | warn from home, crit from the internet |
| Admin sign-in from an address not seen before | syslog | info from home, warn from the internet |
| A home device blocked 500 times in 5 minutes | syslog | warn |
| IPsec tunnel down | agent and syslog | warn |
| Memory, disk, swap or CPU temperature high | agent | warn |
| Base licence ran out | agent | crit |
| A subscription ends within 30 days, or ran out | agent | warn |
| No scheduled config backup | agent | info |
| Restarted in the last 15 minutes | agent | info |
| An error or worse in the system log | syslog | warn, crit for critical |
| No syslog for 10 minutes | hub | warn |

IPS hits and blocks from the internet are normal background noise: they're
counted, not raised. When more than five addresses trip the same pattern at
once (a password spray, a whole network blocked), they fold into one problem
("200 addresses guessing sign-ins") with the first ten in the evidence. Each
pattern remembers at most 5,000 addresses.

## What goes to Overseer

- The agent's numbers as `auto_plugin_sophos-<name>` metrics: `up`,
  `wan_<port>_up`, `mem_pct`, `disk_pct`, `services_running`, `vpn_up`,
  `licence_days_<module>`, and so on.
- From the hub every minute, source `import:sophos`: counts per kind
  (`sophos_log_allowed`, `_denied`, `_ips`, `_atp`, `_login_failed`, …) as
  telemetry, and the notable lines (not plain allowed or blocked traffic) as
  readable `firewall` records. User names become `user-<hash>`; the key lives
  in the hub's database, so a name maps the same way for years. Source and
  destination addresses stay. `import:sophos` is not in Overseer's default
  lookup sources, so T.I.T.A.N never sees it.

## What goes wrong

- **"the firewall's API is off"**: API access isn't turned on.
- **"refused this machine"**: the watcher's address isn't in Allowed IP hosts.
  In Docker, the firewall sees the host's address, not the container's.
- **"the certificate changed"**: the firewall got a new certificate (a firmware
  update can do it). Run `sophos-pin` again.
- **SNMP times out**: the agent isn't on, or Device access doesn't allow SNMP
  from that zone.
- **No logs**: check Log settings points at the hub's LAN address and port, the
  port is published, and `AUTO_SYSLOG_FROM` has the firewall's address.
- If the firewall is the router and it goes down, the watcher can't reach the
  hub either when they're on different networks. The agent keeps its reports
  and sends them when the line is back.
- Gateway and IPsec lines are matched by words ("down", "disconnected", "up")
  because Sophos doesn't document every message. If a real message isn't
  caught, add it to the tests in `internal/sophos` and the matcher.
- Watch each firewall from one agent only. Two agents with the same name both
  get its log problems.
- If Overseer is away, up to 20,000 firewall records wait in the hub and go
  when it's back; past that the oldest are dropped. A hub restart loses them.
- A firewall clock more than a day off is ignored: the line gets the hub's time.
- More than 2,000 lines a second from one firewall: the rest are counted as
  `sophos_log_skipped`, not read. Turn off logging of allowed traffic if you
  see that number grow.
- SFOS versions: written against the published SFOS MIB and API (SFOS 19 to
  22). A VM reports no CPU temperature.

## Testing with a real SNMP agent

`internal/sophos/testdata/snmpd/` has a net-snmp config and a `pass` script
that serve the SFOS values a broken firewall would (memory 93%, IPS dead, a
tunnel down, a subscription ending soon). With `snmpd` installed:

```sh
cd internal/sophos/testdata/snmpd
sed "s#PASS_SCRIPT#$PWD/pass.py#" snmpd.conf > /tmp/snmpd.conf
sudo snmpd -f -Lo -C -c /tmp/snmpd.conf &
SOPHOS_SNMPD=127.0.0.1:16161 go test ./internal/sophos -run RealSNMP
```

It checks v2c and v3 (SHA-256, AES) through the real gosnmp code, and
snmpd's own IF-MIB for port link state (`wan: [lo]`). Without
`SOPHOS_SNMPD` the test is skipped. Syslog can be sent with `logger`:
`logger -n 127.0.0.1 -P 5140 -d 'log_type="Event" log_component="Gateway" message="Gateway WAN_GW is Down"'` (`-T` for TCP).
