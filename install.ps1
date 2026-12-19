param([switch]$WithLHM, [switch]$NoStart, [switch]$Check)

$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$TaskName = 'CrashWatch'
$LhmUrl = 'https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases/download/v0.9.6/LibreHardwareMonitor.zip'
$LhmSha = '086d9f1b5a99e643edc2cfaaac16051685b551e4c5ac0b32a57c58c0e529c001'
$LhmDir = Join-Path $Here 'lib\lhm'

function Find-Python {
    $cands = @()
    $c = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($c) { $cands += $c.Source }
    $cands += "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
    foreach ($p in $cands) {
        if ($p -and (Test-Path $p) -and ($p -notmatch 'WindowsApps')) { return $p }
    }
    return $null
}

$py = Find-Python
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Check) {
    Write-Host "Python:      $py"
    if ($py) { & $py -c "import psutil; print('psutil      ', psutil.__version__)" }
    if ($py) { & $py -c "import pythonnet; print('pythonnet    ok')" 2>$null }
    Write-Host ("LHM:         " + (Test-Path (Join-Path $LhmDir 'LibreHardwareMonitorLib.dll')))
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($t) { Write-Host ("Autostart:   " + $t.State + ", RunLevel " + $t.Principal.RunLevel) } else { Write-Host "Autostart:   nicht eingerichtet" }
    $pawn = Get-Service -Name 'PawnIO*' -ErrorAction SilentlyContinue
    if ($pawn) { Write-Host ("PawnIO:      " + $pawn.Status) } else { Write-Host "PawnIO:      nicht installiert (CPU-/Mainboard-Sensoren fehlen dann)" }
    exit 0
}

if (-not $isAdmin) {
    Write-Host 'Administratorrechte werden einmalig fuer die Aufgabenplanung gebraucht ...'
    $args2 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$($MyInvocation.MyCommand.Path)`"")
    if ($WithLHM) { $args2 += '-WithLHM' }
    if ($NoStart) { $args2 += '-NoStart' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $args2 -Wait
    exit 0
}

if (-not $py) { throw 'Python 3.10+ nicht gefunden. Bitte Python 3.12 von python.org installieren (Haken: Add to PATH).' }
$pyw = Join-Path (Split-Path -Parent $py) 'pythonw.exe'
if (-not (Test-Path $pyw)) { $pyw = $py }

& $py -c "import psutil" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Installiere psutil ...'
    & $py -m pip install --user psutil
}

if ($WithLHM) {
    & $py -c "import pythonnet" 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host 'Installiere pythonnet ...'; & $py -m pip install --user pythonnet }
    New-Item -ItemType Directory -Force -Path $LhmDir | Out-Null
    $zip = Join-Path $env:TEMP 'LibreHardwareMonitor-0.9.6.zip'
    Write-Host "Lade LibreHardwareMonitor v0.9.6 (6.6 MB) von GitHub ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $LhmUrl -OutFile $zip -UseBasicParsing
    $h = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
    if ($h -ne $LhmSha) { Remove-Item $zip; throw "SHA256 stimmt nicht ($h). Abbruch." }
    Expand-Archive -Path $zip -DestinationPath $LhmDir -Force
    Remove-Item $zip
    Get-ChildItem $LhmDir -Recurse -Include *.dll, *.exe | Unblock-File
    $dll = Get-ChildItem $LhmDir -Recurse -Filter LibreHardwareMonitorLib.dll | Select-Object -First 1
    if ($dll -and ($dll.DirectoryName -ne $LhmDir)) { Copy-Item (Join-Path $dll.DirectoryName '*') $LhmDir -Recurse -Force }
    Write-Host 'LibreHardwareMonitor liegt in lib\lhm.'
    if (-not (Get-Service -Name 'PawnIO*' -ErrorAction SilentlyContinue)) {
        Write-Host ''
        Write-Host 'HINWEIS: Fuer CPU-Temperatur und Mainboard-Spannungen braucht LibreHardwareMonitor den Treiber PawnIO.'
        Write-Host 'Er wird NICHT automatisch installiert. Installation: lib\lhm\LibreHardwareMonitor.exe starten,'
        Write-Host 'Options -> Hardware Driver -> PawnIO installieren. Danach CrashWatch neu starten.'
    }
}

$action = New-ScheduledTaskAction -Execute $pyw -Argument '-m crashwatch run --no-browser' -WorkingDirectory $Here
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable
$trigger.Delay = 'PT20S'
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description ('CrashWatch: Absturzdiagnose, nur lesend. Projektordner: ' + $Here) -Force | Out-Null
Write-Host "Autostart eingerichtet (Aufgabe '$TaskName', hoechste Rechte, ohne Konsolenfenster)."

if (-not $NoStart) {
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" | Where-Object { $_.CommandLine -match 'crashwatch run' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-ScheduledTask -TaskName $TaskName
    Write-Host 'CrashWatch laeuft. Symbol unten rechts in der Taskleiste, Dashboard: http://127.0.0.1:8765/'
}
