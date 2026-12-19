$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$($MyInvocation.MyCommand.Path)`"") -Wait
    exit 0
}
Unregister-ScheduledTask -TaskName 'CrashWatch' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" | Where-Object { $_.CommandLine -match 'crashwatch run' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Write-Host 'CrashWatch entfernt. Daten in diagnostics\ bleiben erhalten.'
