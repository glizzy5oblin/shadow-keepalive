#Requires -Version 5.1
<#
    Register the Shadow keep-alive daemon as a Windows Scheduled Task.

    Run from an elevated (admin) PowerShell:
        cd <path-to-this-folder>
        .\install-windows-task.ps1                 # defaults
        .\install-windows-task.ps1 -Port 7011 -Interval 15
        .\install-windows-task.ps1 -Trigger AtStartup   # run at boot, not logon

    What it does:
      * finds a Python interpreter (prefers pythonw.exe = no console window)
      * registers a task that runs shadow_keepalive.py continuously
      * trigger AtLogon by default; the daemon itself loops forever and
        reconnects with backoff, so the task just needs to keep it alive
      * restarts the task if the process dies (up to 3 times / 1 min)
      * disables the 3-day execution cap so the daemon is not killed

    Uninstall:
        Unregister-ScheduledTask -TaskName "ShadowKeepAlive" -Confirm:$false
#>
[CmdletBinding()]
param(
    [string]$TaskName   = "ShadowKeepAlive",
    [string]$ScriptPath = (Join-Path $PSScriptRoot "shadow_keepalive.py"),
    [string]$Host_      = "127.0.0.1",
    [int]   $Port       = 7011,
    [double]$Interval   = 15,
    [ValidateSet("AtLogon","AtStartup")]
    [string]$Trigger    = "AtLogon",
    [string]$LogonUser  = "$env:USERDOMAIN\$env:USERNAME"
)

$ErrorActionPreference = "Stop"

# ---- locate the script -------------------------------------------------
if (-not (Test-Path $ScriptPath)) {
    throw "shadow_keepalive.py not found at $ScriptPath"
}

# ---- locate Python (prefer pythonw = no console window) ----------------
function Find-Python {
    foreach ($name in @("pythonw.exe","python.exe","py.exe")) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($c) { return $c.Source }
    }
    foreach ($p in @("$env:LOCALAPPDATA\Programs\Python\Python*\pythonw.exe")) {
        if (Test-Path $p) { return $p }
    }
    throw "No Python interpreter found (pythonw.exe / python.exe / py.exe)."
}
$Python = Find-Python
$useConsole = $Python -notmatch "pythonw"
if ($useConsole) {
    Write-Host "WARNING: only python.exe found (no pythonw.exe); a console window may appear." -ForegroundColor Yellow
}

# ---- build the argument string -----------------------------------------
$Args = "`"$ScriptPath`" --host $Host_ --port $Port --interval $Interval"

# ---- task settings -----------------------------------------------------
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

# ---- trigger -----------------------------------------------------------
if ($Trigger -eq "AtStartup") {
    $Triggers = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
} else {
    $Triggers = New-ScheduledTaskTrigger -AtLogOn -User $LogonUser
    $Principal = New-ScheduledTaskPrincipal -UserId $LogonUser -LogonType S4U -RunLevel Limited
}

# ---- register (replace if already exists) ------------------------------
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Write-Host "Removing existing task '$TaskName'..." -ForegroundColor Yellow
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

Register-ScheduledTask -TaskName $TaskName `
    -Description "Shadow session keep-alive daemon (ControlProto ping to ShadowStreamer)" `
    -Action (New-ScheduledTaskAction -Execute $Python -Argument $Args -WorkingDirectory (Split-Path $ScriptPath)) `
    -Trigger $Triggers -Settings $Settings -Principal $Principal `
    -Force | Out-Null

Write-Host ""
Write-Host "Task '$TaskName' registered ($Trigger trigger)." -ForegroundColor Green
Write-Host "  script:  $ScriptPath"
Write-Host "  python:  $Python"
Write-Host "  target:  $Host_`:$Port  interval=${Interval}s"
Write-Host "Start now with:"
Write-Host "  Start-ScheduledTask -TaskName '$TaskName'"
Write-Host "Watch the log with:"
Write-Host "  Get-Content `"$ScriptPath`/../shadow_keepalive.log`" -Wait -Tail 20"