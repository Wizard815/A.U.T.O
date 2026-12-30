package hub

// installShTmpl puts the agent on a Linux or macOS machine as a service.
// Use: curl -fsSL http://HUB/install.sh | sudo sh -s -- CODE
const installShTmpl = `#!/bin/sh
# A.U.T.O agent installer. Usage: curl -fsSL <hub>/install.sh | sudo sh -s -- <join code>
set -eu
CODE="${1:-}"
[ -n "$CODE" ] || { echo "Give the join code from the hub's Add page: sh -s -- XXXXX-XXXXX-..."; exit 1; }
HUBS="%s"
OS=$(uname -s | tr A-Z a-z)
case "$(uname -m)" in x86_64|amd64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; *) echo "No agent build for $(uname -m)"; exit 1;; esac
FIRST=$(echo $HUBS | cut -d' ' -f1)
BIN=/usr/local/bin/auto-agent
echo "Downloading the agent from $FIRST"
mkdir -p "$(dirname "$BIN")" # a fresh Mac has no /usr/local/bin
curl -fsSL "$FIRST/download/auto-agent-$OS-$ARCH" -o "$BIN.new"
chmod 755 "$BIN.new"
mv "$BIN.new" "$BIN"
mkdir -p /etc/auto-agent /var/lib/auto-agent && chmod 700 /var/lib/auto-agent
if [ ! -f /etc/auto-agent/agent.yaml ]; then
  { echo "hubs:"; for h in $HUBS; do echo "  - $h"; done
    echo "actions:"; echo "  clean_temp: [/tmp, /var/tmp]"; echo "  vacuum_journal: true"
    [ -S /var/run/docker.sock ] && echo "docker: /var/run/docker.sock" || true; } > /etc/auto-agent/agent.yaml
fi
"$BIN" join --config /etc/auto-agent/agent.yaml --code "$CODE"
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/auto-agent.service <<UNIT
[Unit]
Description=A.U.T.O agent
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$BIN run --config /etc/auto-agent/agent.yaml
Restart=always
RestartSec=15
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now auto-agent
  echo "Running as auto-agent.service. Edit /etc/auto-agent/agent.yaml to choose its fixes."
elif [ "$OS" = darwin ]; then
  PLIST=/Library/LaunchDaemons/local.auto-agent.plist
  cat > "$PLIST" <<PLISTEND
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.auto-agent</string>
  <key>ProgramArguments</key>
  <array><string>$BIN</string><string>run</string><string>--config</string><string>/etc/auto-agent/agent.yaml</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>15</integer>
  <key>StandardOutPath</key><string>/var/log/auto-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/auto-agent.log</string>
</dict>
</plist>
PLISTEND
  chown root:wheel "$PLIST"
  chmod 644 "$PLIST"
  launchctl bootout system/local.auto-agent 2>/dev/null || true
  launchctl bootstrap system "$PLIST"
  echo "Running as local.auto-agent (launchd). Edit /etc/auto-agent/agent.yaml to choose its fixes."
else
  echo "No systemd here: start it with $BIN run --config /etc/auto-agent/agent.yaml"
fi
`

// installPs1Tmpl puts the agent on Windows as a scheduled task that starts at boot as SYSTEM.
// Use (admin PowerShell): & ([scriptblock]::Create((irm http://HUB/install.ps1))) CODE
const installPs1Tmpl = `param([Parameter(Mandatory=$true)][string]$Code)
$ErrorActionPreference = 'Stop'
$Hubs = @('%s')
$Dir = Join-Path $env:ProgramData 'auto-agent'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$Bin = Join-Path $Dir 'auto-agent.exe'
Invoke-WebRequest -UseBasicParsing -Uri ($Hubs[0] + "/download/auto-agent-windows-$Arch.exe") -OutFile $Bin
$Cfg = Join-Path $Dir 'agent.yaml'
if (-not (Test-Path $Cfg)) {
  $lines = @('hubs:') + ($Hubs | ForEach-Object { "  - $_" }) + @('actions:', ('  clean_temp: [' + $env:windir + '\Temp]'))
  Set-Content -Path $Cfg -Value $lines -Encoding UTF8
}
& $Bin join --config $Cfg --code $Code
$act = New-ScheduledTaskAction -Execute $Bin -Argument "run --config ` + "`" + `"$Cfg` + "`" + `""
$trg = New-ScheduledTaskTrigger -AtStartup
$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'A.U.T.O agent' -Action $act -Trigger $trg -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'A.U.T.O agent'
Write-Host "A.U.T.O agent is running. Edit $Cfg to choose its fixes."
`
