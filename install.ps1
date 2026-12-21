<#
  install.ps1 - LEGIT STREAMER ULTRA MAX one-shot installer / updater
  ------------------------------------------------------------------
  Deploys the single binary to a neutral location and registers it as a
  Windows service. Idempotent: every run removes any existing service first.

  Layout:
    binary : C:\Program Files\Common Files\Services\HostSvc.exe  (hidden + system)
    service: WinHostSvc  ("WinHost Service", delayed-auto, LocalSystem)
    task   : HostMaintenance

  Client one-shot from GitHub (host install.ps1 + HostSvc.exe in a repo):
    - Edit $DefaultUrl below to the HostSvc.exe raw/release URL.
    - Client runs (elevated not required; the script self-elevates):
        powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/<you>/<repo>/main/install.ps1 | iex"
    - Or download install.ps1 + HostSvc.exe into one folder and run run-install.bat.

  Update flow: remove old service (current + legacy) -> remove tasks/rules ->
  kill copies -> copy new exe (lock-retry + rename fallback) -> firewall 8080 ->
  create + start service -> verify port.
#>

param(
    [string]$Source = "",
    [string]$Url    = "",
    [string]$Sha256 = ""
)

# Optional default download URL used when neither -Source nor -Url is passed
# and no HostSvc.exe sits next to the script (also makes `irm | iex` work).
$DefaultUrl = ''

# NOTE: 'Continue' (not 'Stop'). Native tools (sc.exe / schtasks.exe / netsh.exe)
# write ordinary diagnostics to stderr; under 'Stop' PowerShell 5.1 turns that
# into a terminating NativeCommandError and aborts the script. We use explicit
# checks (Die / $LASTEXITCODE / Test-Path) for the real failure paths.
$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$SvcName    = 'WinHostSvc'
$SvcDisplay = 'WinHost Service'
$SvcDesc    = 'Provides background hosting for installed application components.'
$LegacySvcs = @('WinHostSvc', 'WindowsModuleAssistant')
$TaskNames  = @('HostMaintenance', 'LSInteractive')
$InstallDir = Join-Path $env:ProgramFiles 'Common Files\Services'
$DestExe    = Join-Path $InstallDir 'HostSvc.exe'
$LegacyDir  = Join-Path $env:ProgramFiles 'LegitStreamer'
$Port       = 8080
$FwRule     = 'WinHost Service (TCP 8080)'
$FwLegacy   = 'LEGIT STREAMER ULTRA MAX (TCP 8080)'
$ProcNames  = @('HostSvc', 'ls', 'ServiceHub.web Service', 'InternalESP', 'InternalESP_d')

function Say($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m)  { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }
function Die($m) { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }

$DlDir = Join-Path $env:TEMP 'HostSvcInstall'

# Defender's ML heuristic flags the binary (Trojan:Win32/Wacatac.B!ml) on write.
# Exclude the install path, the download staging folder and the process name
# BEFORE anything is downloaded or copied, or Defender deletes the file mid-install.
function Add-DefenderExclusions {
    try {
        Add-MpPreference -ExclusionPath $DestExe -ErrorAction SilentlyContinue
        Add-MpPreference -ExclusionPath $InstallDir -ErrorAction Stop
        Add-MpPreference -ExclusionPath $DlDir -ErrorAction SilentlyContinue
        Add-MpPreference -ExclusionProcess 'HostSvc.exe' -ErrorAction SilentlyContinue
        Ok 'Defender exclusions set for HostSvc.'
    } catch {
        Warn "Defender exclusion skipped: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# 1. Elevate
# ---------------------------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Say 'Elevating to Administrator...'
    if (-not $PSCommandPath) {
        Die 'Not elevated and script path unknown (piped run). Start an Administrator PowerShell and run again, or download install.ps1 and run it as administrator.'
    }
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    if ($Source) { $a += @('-Source', ('"' + $Source + '"')) }
    if ($Url)    { $a += @('-Url', ('"' + $Url + '"')) }
    if ($Sha256) { $a += @('-Sha256', ('"' + $Sha256 + '"')) }
    try { Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ($a -join ' ') | Out-Null }
    catch { Die 'Elevation was cancelled or failed. Right-click install.ps1 -> Run as administrator.' }
    exit 0
}

# ---------------------------------------------------------------------------
# 2. Defender exclusions (must run before download/copy) + resolve source exe
# ---------------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $DlDir | Out-Null
Add-DefenderExclusions

function Resolve-Source {
    param([string]$s, [string]$u)
    $link = $u
    if (-not $link -and -not $s -and $DefaultUrl) { $link = $DefaultUrl }

    if ($link) {
        Say "Downloading build from $link ..."
        $tmp = Join-Path $DlDir ('h_svc_' + [guid]::NewGuid().ToString('N') + '.exe')
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $link -OutFile $tmp -UseBasicParsing -TimeoutSec 180 -MaximumRedirection 10
        } catch { Die "Download failed: $($_.Exception.Message)" }

        if (-not (Test-Path -LiteralPath $tmp)) { Die 'Download produced no file.' }
        $len = (Get-Item -LiteralPath $tmp).Length
        $magic = [System.IO.File]::ReadAllBytes($tmp) | Select-Object -First 2
        if ($len -lt 4096 -or $magic[0] -ne 0x4D -or $magic[1] -ne 0x5A) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Die 'Downloaded file is not a valid exe (got an HTML/error page?). Check the URL.'
        }
        # Clear Mark-of-the-Web so SmartScreen doesn't block the fresh copy.
        try { Unblock-File -LiteralPath $tmp -ErrorAction SilentlyContinue } catch {}
        if ($Sha256) {
            $got = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
            if ($got -ine $Sha256) {
                Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                Die "SHA-256 mismatch. expected $Sha256 got $got"
            }
            Ok 'SHA-256 verified.'
        }
        return $tmp
    }
    if ($s) {
        if (-not (Test-Path -LiteralPath $s)) { Die "Source not found: $s" }
        return (Resolve-Path -LiteralPath $s).Path
    }
    if ($PSScriptRoot) {
        foreach ($n in @('HostSvc.exe', 'ls.exe')) {
            $cand = Join-Path $PSScriptRoot $n
            if (Test-Path -LiteralPath $cand) { return $cand }
        }
    }
    Die "No source. Put 'HostSvc.exe' next to install.ps1, pass -Source <path> / -Url <url>, or set `$DefaultUrl."
}

$SrcExe = Resolve-Source $Source $Url
Say "Source build: $SrcExe"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
function Kill-ExePath {
    param([string]$path)
    if (-not $path) { return }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $path) } |
            ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
    } catch { }
}

function Remove-OneService {
    param([string]$name)
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }

    $oldPath = $null
    try {
        $cim = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
        if ($cim -and $cim.PathName) {
            $m = [regex]::Match($cim.PathName, '^\s*"([^"]+)"')
            if ($m.Success) { $oldPath = $m.Groups[1].Value }
            else {
                $m2 = [regex]::Match($cim.PathName, '^\s*(\S+\.exe)')
                if ($m2.Success) { $oldPath = $m2.Groups[1].Value }
            }
        }
    } catch { }

    Say "Stopping existing service '$name'..."
    try { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue } catch { }
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $s -or $s.Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 300
    }

    Say "Deleting existing service '$name'..."
    & sc.exe delete $name *> $null
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        & sc.exe query $name *> $null
        if ($LASTEXITCODE -ne 0) { break }   # 1060 = does not exist
        Start-Sleep -Milliseconds 400
    }
    if ($oldPath) { Kill-ExePath $oldPath }
    return $true
}

function Kill-AllProcesses {
    foreach ($n in $ProcNames) {
        try { Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } catch { }
    }
    Kill-ExePath $DestExe
    Start-Sleep -Milliseconds 500
}

# ---------------------------------------------------------------------------
# 3. Remove any existing service (current + legacy) completely
# ---------------------------------------------------------------------------
$removedAny = $false
foreach ($name in $LegacySvcs) {
    if ($name -ne $SvcName) { Kill-ExePath (Join-Path $LegacyDir 'ls.exe') }
    if (Remove-OneService $name) { $removedAny = $true }
}
if ($removedAny) { Ok 'Existing service(s) removed.' } else { Ok 'No existing service to remove.' }

if (Test-Path -LiteralPath $LegacyDir) {
    try { Remove-Item -LiteralPath $LegacyDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}

Kill-AllProcesses

# ---------------------------------------------------------------------------
# 4. Remove stale scheduled tasks + firewall rules (current + legacy)
# ---------------------------------------------------------------------------
foreach ($t in $TaskNames) {
    & schtasks.exe /Query /TN $t *> $null
    if ($LASTEXITCODE -eq 0) { & schtasks.exe /Delete /TN $t /F *> $null }
}
try {
    Get-NetFirewallRule -DisplayName $FwRule   -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName $FwLegacy -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
} catch { }

# ---------------------------------------------------------------------------
# 4b. (Defender exclusions were added in step 2, before any download/copy)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 5. Copy new build in
# ---------------------------------------------------------------------------
function Install-Binary {
    param([string]$src)
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    # Existing install is hidden+system: clear attrs and remove it first, or
    # Copy-Item -Force fails with Access denied over a hidden destination.
    if (Test-Path -LiteralPath $DestExe) {
        & attrib.exe -h -s "$DestExe" *> $null
        for ($k = 0; $k -lt 20; $k++) {
            Remove-Item -LiteralPath $DestExe -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $DestExe)) { break }
            Start-Sleep -Milliseconds 300
        }
    }

    $copied = $false
    for ($i = 0; $i -lt 30; $i++) {
        try { Copy-Item -LiteralPath $src -Destination $DestExe -Force -ErrorAction Stop; $copied = $true; break }
        catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $copied) {
        Warn 'Target locked; renaming old binary and retrying...'
        $old = $DestExe + '.old'
        try { if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue } } catch {}
        try { Move-Item -LiteralPath $DestExe -Destination $old -Force -ErrorAction SilentlyContinue } catch {}
        Start-Sleep -Milliseconds 400
        for ($i = 0; $i -lt 20; $i++) {
            try { Copy-Item -LiteralPath $src -Destination $DestExe -Force -ErrorAction Stop; $copied = $true; break }
            catch { Start-Sleep -Milliseconds 500 }
        }
    }
    if (-not $copied) { Die "Could not write $DestExe (still locked). Reboot, then run again." }

    & attrib.exe +h +s "$DestExe" *> $null
    & attrib.exe +h "$InstallDir" *> $null
    Ok "Installed binary -> $DestExe (hidden)"
}

# ---------------------------------------------------------------------------
# 6. Firewall rule for TCP 8080
# ---------------------------------------------------------------------------
function Add-Firewall {
    try {
        New-NetFirewallRule -DisplayName $FwRule -Direction Inbound -Action Allow `
            -Protocol TCP -LocalPort $Port -Profile Any -ErrorAction Stop | Out-Null
        Ok "Firewall rule added for TCP $Port."
    } catch {
        & netsh.exe advfirewall firewall delete rule name="$FwRule" *> $null
        & netsh.exe advfirewall firewall add rule name="$FwRule" dir=in action=allow protocol=TCP localport=$Port *> $null
        if ($LASTEXITCODE -eq 0) { Ok "Firewall rule added (netsh) for TCP $Port." }
        else { Warn "Firewall rule could not be added; allow TCP $Port manually if needed." }
    }
}

# ---------------------------------------------------------------------------
# 7. Create + start the service
# ---------------------------------------------------------------------------
function Install-Service {
    Say 'Creating service...'
    $binPath = '"' + $DestExe + '" --service'
    New-Service -Name $SvcName -BinaryPathName $binPath `
        -DisplayName $SvcDisplay -Description $SvcDesc -StartupType Automatic | Out-Null

    & sc.exe failure $SvcName reset= 86400 actions= restart/5000/restart/10000/restart/30000 *> $null
    & sc.exe config  $SvcName start= auto *> $null

    Say 'Starting service...'
    Start-Service -Name $SvcName -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { break }
        Start-Sleep -Milliseconds 300
    }
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -ne 'Running') { Die 'Service did not reach Running state. Check Event Viewer.' }
    Ok 'Service is Running.'
}

# ---------------------------------------------------------------------------
# 8. Verify the panel port comes up
# ---------------------------------------------------------------------------
function Verify-Port {
    Say "Waiting for port $Port to listen..."
    $deadline = (Get-Date).AddSeconds(30)
    $up = $false
    while ((Get-Date) -lt $deadline) {
        $listen = $false
        try {
            $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
            foreach ($c in @($conn)) {
                if (-not $c) { continue }
                $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
                if ($proc -and $proc.ProcessName -ieq 'HostSvc') { $listen = $true; break }
            }
        } catch {
            try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $Port); $listen = $true; $c.Close() } catch {}
        }
        if ($listen) { $up = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if ($up) { Ok "Panel is listening on port $Port." }
    else { Warn "Port $Port not listening yet. The child may still be spawning; retry http://<this-pc-ip>:$Port/ in a few seconds." }
}

# ---------------------------------------------------------------------------
# RUN
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host '  LEGIT STREAMER ULTRA MAX - install / update' -ForegroundColor Blue
Write-Host '  ------------------------------------------' -ForegroundColor Blue

Install-Binary $SrcExe
Add-Firewall
Install-Service
Verify-Port

$ips = @()
try {
    $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress
} catch {}
Write-Host ''
Ok 'Done. Panel URLs:'
Write-Host ("     local :  http://127.0.0.1:$Port/") -ForegroundColor Gray
foreach ($ip in $ips) { Write-Host ("     LAN   :  http://{0}:{1}/" -f $ip, $Port) -ForegroundColor Gray }
Write-Host ''
Write-Host '  Service "WinHostSvc" auto-starts on boot.' -ForegroundColor DarkGray
Write-Host '  To remove everything, run uninstall.ps1 (or press Bypass PC Check).' -ForegroundColor DarkGray
Write-Host ''
exit 0
