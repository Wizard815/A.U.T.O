# A.U.T.O plugin for Windows: pending updates and a pending reboot.
# Put it in C:\ProgramData\auto-agent\plugins.d\.
$ErrorActionPreference = 'SilentlyContinue'
$pending = 0
$s = New-Object -ComObject Microsoft.Update.Session
if ($s) { $pending = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0").Updates.Count }
$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$problems = @()
if ($reboot) { $problems += @{ key = 'reboot'; severity = 'warn'; summary = 'Windows needs a reboot to finish updating' } }
if ($pending -gt 0) { $problems += @{ key = 'updates'; severity = 'info'; summary = "$pending Windows updates are waiting" } }
@{ metrics = @{ updates_pending = $pending; reboot_pending = [int]$reboot }; problems = $problems } | ConvertTo-Json -Depth 4 -Compress
